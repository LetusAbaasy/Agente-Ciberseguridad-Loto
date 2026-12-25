---
name: implementing-aws-config-rules-for-compliance
description: 'Implementa reglas administradas y personalizadas de AWS Config para el monitoreo
  continuo del cumplimiento de recursos de AWS alineado con CIS y PCI DSS, configurando
  remediación automática con SSM Automation y agregando datos de cumplimiento entre cuentas.
  Úsalo al establecer monitoreo continuo de cumplimiento, detectar desviaciones de configuración
  o construir un panel de cumplimiento multicuenta mediante AWS Organizations.'
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- aws
- config-rules
- compliance
- automation
- remediation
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

# Implementación de Reglas de AWS Config para Cumplimiento

## Cuándo Usar

- Al establecer monitoreo continuo de cumplimiento para recursos de AWS frente a estándares regulatorios
- Al implementar detección y remediación automatizadas de desviaciones de configuración
- Al construir un panel de cumplimiento en múltiples cuentas de AWS usando AWS Organizations
- Cuando los equipos de auditoría requieren evidencia de cumplimiento continuo en lugar de evaluaciones puntuales
- Al desplegar barreras de control que detectan recursos no conformes minutos después de su creación

**No usar** para detección de amenazas en tiempo real (usa GuardDuty), para escaneo de vulnerabilidades de aplicaciones (usa Inspector) ni para evaluaciones puntuales de cumplimiento (usa Prowler para auditorías ad-hoc más rápidas).

## Prerrequisitos

- Grabación de AWS Config habilitada en todas las cuentas y regiones objetivo
- Rol IAM con permisos `config:*`, `ssm:*` y `lambda:*` para la gestión de reglas
- AWS Organizations con administrador delegado para la agregación de Config
- Bucket S3 para el canal de entrega de Config y tema SNS para notificaciones
- CloudFormation StackSets o Terraform para despliegue multicuenta de reglas

## Flujo de Trabajo

### Paso 1: Habilitar la Grabación de AWS Config

Configura el grabador de Config y el canal de entrega en cada cuenta objetivo.

```bash
# Create S3 bucket for Config data
aws s3api create-bucket \
  --bucket config-compliance-data-ACCOUNT_ID \
  --region us-east-1

# Create Config service role
aws iam create-service-linked-role --aws-service-name config.amazonaws.com

# Start the Config recorder
aws configservice put-configuration-recorder \
  --configuration-recorder name=default,roleARN=arn:aws:iam::ACCOUNT:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig \
  --recording-group allSupported=true,includeGlobalResourceTypes=true

# Set up delivery channel
aws configservice put-delivery-channel \
  --delivery-channel '{
    "name": "default",
    "s3BucketName": "config-compliance-data-ACCOUNT_ID",
    "snsTopicARN": "arn:aws:sns:us-east-1:ACCOUNT:config-notifications",
    "configSnapshotDeliveryProperties": {"deliveryFrequency": "TwentyFour_Hours"}
  }'

# Start recording
aws configservice start-configuration-recorder --configuration-recorder-name default
```

### Paso 2: Desplegar Reglas Administradas de Config para Cumplimiento CIS

Habilita las reglas de Config administradas por AWS que se mapean a los controles de CIS AWS Foundations Benchmark.

```bash
# S3 bucket security rules
aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "s3-bucket-public-read-prohibited",
  "Source": {"Owner": "AWS", "SourceIdentifier": "S3_BUCKET_PUBLIC_READ_PROHIBITED"}
}'

aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "s3-bucket-server-side-encryption-enabled",
  "Source": {"Owner": "AWS", "SourceIdentifier": "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"}
}'

aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "s3-bucket-ssl-requests-only",
  "Source": {"Owner": "AWS", "SourceIdentifier": "S3_BUCKET_SSL_REQUESTS_ONLY"}
}'

# IAM security rules
aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "iam-root-access-key-check",
  "Source": {"Owner": "AWS", "SourceIdentifier": "IAM_ROOT_ACCESS_KEY_CHECK"}
}'

aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "mfa-enabled-for-iam-console-access",
  "Source": {"Owner": "AWS", "SourceIdentifier": "MFA_ENABLED_FOR_IAM_CONSOLE_ACCESS"}
}'

aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "iam-password-policy",
  "Source": {"Owner": "AWS", "SourceIdentifier": "IAM_PASSWORD_POLICY"},
  "InputParameters": "{\"RequireUppercaseCharacters\":\"true\",\"RequireLowercaseCharacters\":\"true\",\"RequireSymbols\":\"true\",\"RequireNumbers\":\"true\",\"MinimumPasswordLength\":\"14\"}"
}'

# Network security rules
aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "restricted-ssh",
  "Source": {"Owner": "AWS", "SourceIdentifier": "INCOMING_SSH_DISABLED"}
}'

aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "vpc-flow-logs-enabled",
  "Source": {"Owner": "AWS", "SourceIdentifier": "VPC_FLOW_LOGS_ENABLED"}
}'

# Encryption rules
aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "rds-storage-encrypted",
  "Source": {"Owner": "AWS", "SourceIdentifier": "RDS_STORAGE_ENCRYPTED"}
}'

aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "encrypted-volumes",
  "Source": {"Owner": "AWS", "SourceIdentifier": "ENCRYPTED_VOLUMES"}
}'
```

### Paso 3: Crear Reglas Personalizadas de Config con Lambda

Crea reglas personalizadas para requisitos de cumplimiento específicos de la organización.

```python
# custom_config_rule.py - Ensure EC2 instances have required tags
import json
import boto3

config = boto3.client('config')

REQUIRED_TAGS = ['Environment', 'Owner', 'CostCenter', 'Project']

def lambda_handler(event, context):
    invoking_event = json.loads(event['invokingEvent'])
    configuration_item = invoking_event.get('configurationItem', {})

    if configuration_item['resourceType'] != 'AWS::EC2::Instance':
        return

    tags = {t['key']: t['value'] for t in configuration_item.get('tags', [])}
    missing_tags = [tag for tag in REQUIRED_TAGS if tag not in tags]

    if missing_tags:
        compliance = 'NON_COMPLIANT'
        annotation = f"Missing required tags: {', '.join(missing_tags)}"
    else:
        compliance = 'COMPLIANT'
        annotation = 'All required tags present'

    config.put_evaluations(
        Evaluations=[{
            'ComplianceResourceType': configuration_item['resourceType'],
            'ComplianceResourceId': configuration_item['resourceId'],
            'ComplianceType': compliance,
            'Annotation': annotation,
            'OrderingTimestamp': configuration_item['configurationItemCaptureTime']
        }],
        ResultToken=event['resultToken']
    )
```

```bash
# Deploy the custom rule
aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "ec2-required-tags",
  "Source": {
    "Owner": "CUSTOM_LAMBDA",
    "SourceIdentifier": "arn:aws:lambda:us-east-1:ACCOUNT:function:config-required-tags",
    "SourceDetails": [{
      "EventSource": "aws.config",
      "MessageType": "ConfigurationItemChangeNotification"
    }]
  },
  "Scope": {"ComplianceResourceTypes": ["AWS::EC2::Instance"]}
}'
```

### Paso 4: Configurar la Remediación Automática

Configura documentos de SSM Automation para la remediación automática de recursos no conformes.

```bash
# Auto-remediate public S3 buckets
aws configservice put-remediation-configurations --remediation-configurations '[{
  "ConfigRuleName": "s3-bucket-public-read-prohibited",
  "TargetType": "SSM_DOCUMENT",
  "TargetId": "AWS-DisableS3BucketPublicReadWrite",
  "Parameters": {
    "S3BucketName": {"ResourceValue": {"Value": "RESOURCE_ID"}},
    "AutomationAssumeRole": {"StaticValue": {"Values": ["arn:aws:iam::ACCOUNT:role/ConfigRemediationRole"]}}
  },
  "Automatic": true,
  "MaximumAutomaticAttempts": 3,
  "RetryAttemptSeconds": 60
}]'

# Auto-remediate unencrypted EBS volumes
aws configservice put-remediation-configurations --remediation-configurations '[{
  "ConfigRuleName": "encrypted-volumes",
  "TargetType": "SSM_DOCUMENT",
  "TargetId": "AWS-EnableEBSEncryptionByDefault",
  "Parameters": {
    "AutomationAssumeRole": {"StaticValue": {"Values": ["arn:aws:iam::ACCOUNT:role/ConfigRemediationRole"]}}
  },
  "Automatic": true,
  "MaximumAutomaticAttempts": 1,
  "RetryAttemptSeconds": 300
}]'

# Auto-remediate security groups allowing SSH from 0.0.0.0/0
aws configservice put-remediation-configurations --remediation-configurations '[{
  "ConfigRuleName": "restricted-ssh",
  "TargetType": "SSM_DOCUMENT",
  "TargetId": "AWS-DisablePublicAccessForSecurityGroup",
  "Parameters": {
    "GroupId": {"ResourceValue": {"Value": "RESOURCE_ID"}},
    "AutomationAssumeRole": {"StaticValue": {"Values": ["arn:aws:iam::ACCOUNT:role/ConfigRemediationRole"]}}
  },
  "Automatic": true,
  "MaximumAutomaticAttempts": 3,
  "RetryAttemptSeconds": 60
}]'
```

### Paso 5: Configurar la Agregación Multicuenta

Agrega los datos de cumplimiento de todas las cuentas de la organización en una vista centralizada.

```bash
# Create a Config aggregator for the organization
aws configservice put-configuration-aggregator \
  --configuration-aggregator-name org-compliance-aggregator \
  --organization-aggregation-source '{
    "RoleArn": "arn:aws:iam::ACCOUNT:role/ConfigAggregatorRole",
    "AllAwsRegions": true
  }'

# Query aggregate compliance across all accounts
aws configservice get-aggregate-compliance-details-by-config-rule \
  --configuration-aggregator-name org-compliance-aggregator \
  --config-rule-name s3-bucket-public-read-prohibited \
  --compliance-type NON_COMPLIANT \
  --query 'AggregateEvaluationResults[*].[AccountId,AwsRegion,EvaluationResultIdentifier.EvaluationResultQualifier.ResourceId,ComplianceType]' \
  --output table

# Get compliance summary by account
aws configservice get-aggregate-compliance-summary-by-source \
  --configuration-aggregator-name org-compliance-aggregator \
  --query 'AggregateComplianceCounts[*].[GroupName,ComplianceSummary.CompliantResourceCount.CappedCount,ComplianceSummary.NonCompliantResourceCount.CappedCount]' \
  --output table
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| AWS Config Rule | Una verificación de cumplimiento que evalúa si las configuraciones de recursos de AWS cumplen los requisitos especificados, de forma continua o programada |
| Managed Rule | Regla de Config preconstruida proporcionada por AWS con lógica estandarizada para comprobaciones comunes como cifrado y acceso público |
| Custom Rule | Regla de Config específica de la organización respaldada por una función Lambda que evalúa lógica de cumplimiento personalizada |
| Remediation Action | Documento de SSM Automation o función Lambda activada para corregir automáticamente recursos no conformes |
| Configuration Aggregator | Función de AWS Config que recopila datos de cumplimiento de múltiples cuentas y regiones en una vista centralizada |
| Conformance Pack | Colección de reglas de Config y acciones de remediación empaquetadas como una unidad desplegable para marcos de cumplimiento específicos |

## Herramientas y Sistemas

- **AWS Config**: Servicio de grabación continua de configuraciones y evaluación de cumplimiento para recursos de AWS
- **SSM Automation**: Documentos de AWS Systems Manager para ejecutar acciones de remediación automatizada sobre recursos no conformes
- **Config Conformance Packs**: Colecciones de reglas preconstruidas para cumplimiento de CIS, PCI DSS, NIST 800-53 e HIPAA
- **CloudFormation StackSets**: Mecanismo de despliegue multicuenta para reglas de Config a través de AWS Organizations
- **Config Aggregator**: Consolidación de datos de cumplimiento entre cuentas y regiones

## Escenarios Comunes

### Escenario: Despliegue de Monitoreo de Cumplimiento CIS en 30 Cuentas de AWS

**Contexto**: Una empresa de servicios financieros necesita demostrar cumplimiento continuo de CIS AWS Foundations Benchmark en sus 30 cuentas de producción para su auditoría anual SOC 2.

**Enfoque**:
1. Habilita la grabación de AWS Config en todas las cuentas mediante CloudFormation StackSets
2. Despliega el conformance pack de CIS en todas las cuentas usando StackSets
3. Configura un agregador de Config en la cuenta de seguridad para visibilidad en toda la organización
4. Configura remediación automática para reglas seguras de corregir (S3 público, volúmenes sin cifrar)
5. Crea reglas de EventBridge para alertar sobre nuevas evaluaciones NON_COMPLIANT
6. Construye un informe semanal de cumplimiento agregando puntajes de todas las cuentas
7. Almacena instantáneas de Config en S3 con políticas de ciclo de vida para retención de auditoría

**Errores comunes**: La grabación de Config genera costos por cada elemento de configuración registrado. En cuentas con muchos recursos, los costos pueden ser significativos. Usa grupos de grabación específicos para enfocarte en los tipos de recursos relevantes para el cumplimiento en lugar de grabar todos los recursos. La remediación automática de reglas de red (grupos de seguridad) puede interrumpir aplicaciones si la regla era intencionalmente permisiva.

## Formato de Salida

```
AWS Config Compliance Report
===============================
Organization: Acme Financial (30 accounts)
Framework: CIS AWS Foundations 1.4
Report Date: 2026-02-23
Config Rules Active: 48

COMPLIANCE SUMMARY:
  Overall Compliance: 87%
  Compliant Resources:     4,234
  Non-Compliant Resources:   612
  Not Applicable:            189

TOP NON-COMPLIANT RULES:
  encrypted-volumes:              89 resources (14 accounts)
  vpc-flow-logs-enabled:          67 resources (12 accounts)
  mfa-enabled-for-iam-console:    45 resources (8 accounts)
  s3-bucket-ssl-requests-only:    34 resources (6 accounts)
  restricted-ssh:                 28 resources (5 accounts)

AUTO-REMEDIATION (Last 30 Days):
  Public S3 buckets remediated:    12
  Security groups restricted:       8
  EBS default encryption enabled:   6
  Total auto-remediated:           26
  Failed remediation attempts:      3

ACCOUNT COMPLIANCE RANKING:
  1. prod-core (account-001):     96% compliant
  2. prod-data (account-002):     94% compliant
  ...
  30. dev-sandbox (account-030):  68% compliant
```
