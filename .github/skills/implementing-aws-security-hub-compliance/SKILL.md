---
name: implementing-aws-security-hub-compliance
description: 'Despliega AWS Security Hub, respaldado por AWS Config, para agregar
  hallazgos de GuardDuty, Inspector, Macie, Firewall Manager y Prowler en organizaciones
  AWS multicuenta, habilitar estándares como CIS AWS Foundations y PCI DSS, y automatizar
  la remediación mediante EventBridge y Lambda. Usar para centralizar el monitoreo
  de cumplimiento en AWS o paneles ejecutivos de cumplimiento; no para detección de
  amenazas (GuardDuty) ni clasificación de datos (Macie).

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- aws
- security-hub
- compliance
- cspm
- cis-benchmark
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

# Implementar Cumplimiento con AWS Security Hub

## Cuándo Usar

- Al establecer gestión centralizada de postura de seguridad en múltiples cuentas de AWS
- Cuando los requisitos de cumplimiento exijan monitoreo continuo frente a estándares CIS, PCI DSS o NIST 800-53
- Al agregar hallazgos de GuardDuty, Inspector, Macie, Firewall Manager y herramientas de terceros
- Al construir flujos automatizados de remediación activados por hallazgos de seguridad
- Cuando los interesados ejecutivos requieran un panel de cumplimiento de seguridad en toda la organización

**No usar** para detección de amenazas en tiempo real (usar GuardDuty), para escaneo de vulnerabilidades (usar Inspector) ni para clasificación de datos (usar Macie). Security Hub agrega hallazgos de estos servicios pero no los reemplaza.

## Requisitos Previos

- AWS Organizations con administrador delegado para Security Hub
- Permisos IAM para `securityhub:*`, `config:*`, `events:*` y `lambda:*`
- AWS Config habilitado en todas las cuentas y regiones objetivo (requerido por Security Hub)
- CloudFormation StackSets o Terraform para despliegue multicuenta
- Temas SNS configurados para enrutar alertas al equipo de seguridad

## Flujo de Trabajo

### Paso 1: Habilitar Security Hub con Estándares de Cumplimiento

Habilitar Security Hub en la cuenta de administración y seleccionar los estándares de cumplimiento a evaluar.

```bash
# Enable Security Hub in the current account/region
aws securityhub enable-security-hub \
  --enable-default-standards \
  --control-finding-generator SECURITY_CONTROL

# Enable specific compliance standards
aws securityhub batch-enable-standards --standards-subscription-requests \
  '[
    {"StandardsArn": "arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0"},
    {"StandardsArn": "arn:aws:securityhub:us-east-1::standards/cis-aws-foundations-benchmark/v/1.4.0"},
    {"StandardsArn": "arn:aws:securityhub:us-east-1::standards/pci-dss/v/3.2.1"},
    {"StandardsArn": "arn:aws:securityhub:us-east-1::standards/nist-800-53/v/5.0.0"}
  ]'

# Verify enabled standards
aws securityhub get-enabled-standards \
  --query 'StandardsSubscriptions[*].[StandardsArn,StandardsStatus]' --output table
```

### Paso 2: Configurar Agregación Multicuenta

Configurar un administrador delegado y agregar hallazgos de todas las cuentas de la organización.

```bash
# Designate a delegated admin (run from management account)
aws securityhub enable-organization-admin-account \
  --admin-account-id 111122223333

# From the delegated admin account, enable auto-enrollment
aws securityhub update-organization-configuration \
  --auto-enable \
  --auto-enable-standards DEFAULT

# Create a finding aggregator for cross-region aggregation
aws securityhub create-finding-aggregator \
  --region-linking-mode ALL_REGIONS

# List member accounts
aws securityhub list-members \
  --query 'Members[*].[AccountId,MemberStatus]' --output table
```

### Paso 3: Revisar Puntuaciones de Cumplimiento y Controles Fallidos

Consultar Security Hub para conocer la postura de cumplimiento en los estándares habilitados e identificar controles con fallos.

```bash
# Get overall compliance score for CIS benchmark
aws securityhub get-standards-control-associations \
  --security-control-id "IAM.1" \
  --query 'StandardsControlAssociationSummaries[*].[StandardsArn,AssociationStatus]' \
  --output table

# List all failed controls
aws securityhub get-findings \
  --filters '{
    "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}],
    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}]
  }' \
  --sort-criteria '{"Field": "SeverityNormalized", "SortOrder": "desc"}' \
  --max-items 50 \
  --query 'Findings[*].[Title,Severity.Label,Compliance.Status,Resources[0].Id]' \
  --output table

# Get finding counts by severity
aws securityhub get-insight-results \
  --insight-arn "arn:aws:securityhub:us-east-1:111122223333:insight/111122223333/default/2"
```

### Paso 4: Crear Insights de Seguridad Personalizados

Construir insights personalizados para rastrear prioridades de seguridad específicas de la organización.

```bash
# Create insight for publicly accessible resources
aws securityhub create-insight \
  --name "Publicly Accessible Resources" \
  --filters '{
    "ResourceType": [
      {"Value": "AwsS3Bucket", "Comparison": "EQUALS"},
      {"Value": "AwsEc2SecurityGroup", "Comparison": "EQUALS"},
      {"Value": "AwsRdsDbInstance", "Comparison": "EQUALS"}
    ],
    "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}],
    "SeverityLabel": [{"Value": "CRITICAL", "Comparison": "EQUALS"}, {"Value": "HIGH", "Comparison": "EQUALS"}]
  }' \
  --group-by-attribute "ResourceType"

# Create insight for unencrypted resources
aws securityhub create-insight \
  --name "Unencrypted Resources Across Accounts" \
  --filters '{
    "Title": [{"Value": "encryption", "Comparison": "CONTAINS"}],
    "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}]
  }' \
  --group-by-attribute "AwsAccountId"
```

### Paso 5: Configurar Remediación Automatizada con EventBridge

Configurar reglas de EventBridge para activar remediación automática basada en Lambda para tipos específicos de hallazgos.

```bash
# Create EventBridge rule for Security Hub findings
aws events put-rule \
  --name "security-hub-critical-findings" \
  --event-pattern '{
    "source": ["aws.securityhub"],
    "detail-type": ["Security Hub Findings - Imported"],
    "detail": {
      "findings": {
        "Severity": {"Label": ["CRITICAL"]},
        "Compliance": {"Status": ["FAILED"]},
        "Workflow": {"Status": ["NEW"]}
      }
    }
  }'

# Example Lambda auto-remediation for S3 public access (Python)
cat > /tmp/remediate_s3.py << 'PYEOF'
import boto3
import json

def lambda_handler(event, context):
    s3 = boto3.client('s3')
    securityhub = boto3.client('securityhub')

    for finding in event['detail']['findings']:
        if 'S3' in finding.get('Title', '') and 'public' in finding.get('Title', '').lower():
            bucket_arn = finding['Resources'][0]['Id']
            bucket_name = bucket_arn.split(':::')[-1]

            s3.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': True,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': True
                }
            )

            securityhub.batch_update_findings(
                FindingIdentifiers=[{
                    'Id': finding['Id'],
                    'ProductArn': finding['ProductArn']
                }],
                Workflow={'Status': 'RESOLVED'},
                Note={
                    'Text': 'Auto-remediated: Block Public Access enabled',
                    'UpdatedBy': 'security-hub-auto-remediation'
                }
            )
    return {'statusCode': 200}
PYEOF
```

### Paso 6: Exportar Hallazgos y Generar Informes de Cumplimiento

Exportar hallazgos de Security Hub para informes e integración con plataformas SIEM o GRC externas.

```bash
# Export all findings to S3 via a custom script
aws securityhub get-findings \
  --filters '{
    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}]
  }' \
  --max-items 1000 \
  --output json > security-hub-findings-export.json

# Send critical findings to SNS
aws sns publish \
  --topic-arn arn:aws:sns:us-east-1:111122223333:security-alerts \
  --subject "Security Hub Daily Summary" \
  --message file://daily-summary.json

# Integrate with third-party SIEM via EventBridge
aws events put-targets \
  --rule security-hub-critical-findings \
  --targets '[{
    "Id": "splunk-hec",
    "Arn": "arn:aws:events:us-east-1:111122223333:api-destination/splunk-hec",
    "HttpParameters": {
      "HeaderParameters": {"Authorization": "Splunk HEC_TOKEN"}
    }
  }]'
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Security Hub | Servicio de AWS que agrega hallazgos de seguridad de servicios AWS y herramientas de terceros, evalúa cumplimiento frente a estándares y proporciona un panel unificado |
| Estándar de Seguridad | Conjunto predefinido de controles de seguridad (CIS, PCI DSS, NIST 800-53) que Security Hub evalúa frente a tu configuración de AWS |
| Control de Seguridad | Comprobación individual dentro de un estándar que evalúa la configuración de un recurso AWS específico, como si los buckets S3 bloquean el acceso público |
| Hallazgo (Finding) | Problema de seguridad detectado por Security Hub o un servicio integrado, en formato AWS Security Finding Format (ASFF) |
| Insight | Agrupación personalizada o administrada de hallazgos por un atributo específico para análisis de seguridad |
| ASFF | AWS Security Finding Format, el esquema JSON estandarizado usado por todas las integraciones de Security Hub para representación consistente de hallazgos |

## Herramientas y Sistemas

- **AWS Security Hub**: Plataforma central de agregación y evaluación de cumplimiento para hallazgos de seguridad en cuentas AWS
- **AWS Config**: Servicio de registro de configuraciones requerido por Security Hub para evaluar el cumplimiento de recursos
- **Amazon EventBridge**: Bus de eventos para enrutar hallazgos de Security Hub a Lambda, SNS o sistemas externos de remediación
- **AWS Lambda**: Cómputo sin servidor para funciones de remediación automatizada activadas por hallazgos de Security Hub
- **Prowler**: Herramienta de código abierto que puede enviar hallazgos a Security Hub mediante integración ASFF

## Escenarios Comunes

### Escenario: Desplegar Security Hub en una Organización de 50 Cuentas

**Contexto**: Un equipo de seguridad necesita habilitar Security Hub con estándares CIS y FSBP en todas las cuentas de una organización de AWS, con agregación centralizada y alertas automatizadas.

**Enfoque**:
1. Habilitar Security Hub en la cuenta de administración y designar una cuenta de seguridad como administrador delegado
2. Configurar la habilitación automática para todas las cuentas miembro existentes y nuevas mediante `update-organization-configuration`
3. Crear un agregador de hallazgos entre regiones para consolidar resultados en la cuenta administradora
4. Habilitar los estándares CIS AWS Foundations 1.4 y AWS FSBP en todas las cuentas
5. Crear reglas de EventBridge para dirigir hallazgos CRÍTICOS a PagerDuty y todos los hallazgos a Splunk
6. Construir insights personalizados para los principales riesgos organizacionales: recursos públicos, falta de cifrado y credenciales sin usar
7. Programar informes semanales de cumplimiento para los interesados usando Lambda y SES

**Errores Comunes**: Security Hub requiere que AWS Config esté habilitado en cada cuenta y región. No habilitar Config hará que los controles aparezcan como "No data" en lugar de PASSED o FAILED. Las cuentas miembro con Config deshabilitado producirán puntuaciones de cumplimiento incompletas.

## Formato de Salida

```
AWS Security Hub Compliance Report
=====================================
Organization: acme-corp (50 accounts)
Region: us-east-1 (aggregated from all regions)
Report Date: 2026-02-23
Standards Enabled: CIS 1.4, FSBP v1.0, PCI DSS 3.2.1

COMPLIANCE SCORES:
  CIS AWS Foundations 1.4:     78% (142/182 controls passing)
  AWS FSBP v1.0.0:             85% (198/233 controls passing)
  PCI DSS 3.2.1:               72% (89/124 controls passing)

CRITICAL FINDINGS: 23
HIGH FINDINGS: 87
MEDIUM FINDINGS: 245
LOW FINDINGS: 412

TOP FAILING CONTROLS:
  [IAM.6]  MFA not enabled for root account           12 accounts
  [S3.2]   S3 Block Public Access not enabled          8 accounts
  [EC2.19] Security groups allow unrestricted access   15 accounts
  [RDS.3]  RDS encryption at rest not enabled          6 accounts

AUTO-REMEDIATION ACTIONS (Last 30 Days):
  S3 Block Public Access enabled:    14
  Security Group rules restricted:    8
  CloudTrail logging re-enabled:      3
  Total auto-remediated findings:    25
```
