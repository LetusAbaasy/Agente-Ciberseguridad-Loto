---
name: implementing-aws-macie-for-data-classification
description: Habilita y configura Amazon Macie mediante AWS CLI/Terraform para descubrir, clasificar y proteger datos sensibles (PII, datos financieros, credenciales) en S3 usando aprendizaje automático y coincidencia de patrones, incluyendo trabajos de descubrimiento, identificadores de datos personalizados, listas de permitidos y remediación basada en EventBridge. Úsalo al configurar clasificación de datos en S3, DLP en la nube o auditorías de datos sensibles desprotegidos en S3.
domain: cybersecurity
subdomain: cloud-security
tags:
- aws
- macie
- data-classification
- s3
- pii
- sensitive-data
- dlp
- compliance
atlas_techniques:
- AML.T0043
- AML.T0018
nist_ai_rmf:
- GOVERN-1.1
- GOVERN-4.2
- MAP-2.3
- MEASURE-2.7
- MEASURE-2.5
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
- T1003
---

# Implementación de AWS Macie para Clasificación de Datos

## Descripción General

Amazon Macie es un servicio completamente administrado de seguridad y privacidad de datos que utiliza aprendizaje automático y coincidencia de patrones para descubrir y proteger datos sensibles en Amazon S3. Macie evalúa automáticamente tu inventario de buckets S3 diariamente e identifica objetos que contienen PII, información financiera, credenciales y otros tipos de datos sensibles. Ofrece dos enfoques de descubrimiento: descubrimiento automatizado de datos sensibles para visibilidad amplia y trabajos de descubrimiento específicos para análisis profundo.


## Cuándo Usar

- Al desplegar o configurar capacidades de clasificación de datos con AWS Macie en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Prerrequisitos

- Cuenta de AWS con buckets S3 que contengan datos para clasificar
- Permisos IAM para la configuración del servicio Macie
- Configuración de AWS Organizations (para despliegue multicuenta)
- Buckets S3 en regiones compatibles

## Habilitar Macie

### Mediante AWS CLI

```bash
# Enable Macie in the current account/region
aws macie2 enable-macie

# Verify Macie is enabled
aws macie2 get-macie-session

# Enable automated sensitive data discovery
aws macie2 update-automated-discovery-configuration \
  --status ENABLED
```

### Mediante Terraform

```hcl
resource "aws_macie2_account" "main" {}

resource "aws_macie2_classification_export_configuration" "main" {
  depends_on = [aws_macie2_account.main]

  s3_destination {
    bucket_name = aws_s3_bucket.macie_results.id
    key_prefix  = "macie-findings/"
    kms_key_arn = aws_kms_key.macie.arn
  }
}
```

## Configurar Trabajos de Descubrimiento

### Crear un trabajo de clasificación para buckets específicos

```bash
aws macie2 create-classification-job \
  --job-type ONE_TIME \
  --name "pii-scan-production-buckets" \
  --s3-job-definition '{
    "bucketDefinitions": [{
      "accountId": "123456789012",
      "buckets": [
        "production-data-bucket",
        "customer-records-bucket"
      ]
    }]
  }' \
  --managed-data-identifier-selector ALL
```

### Crear un trabajo recurrente programado

```bash
aws macie2 create-classification-job \
  --job-type SCHEDULED \
  --name "weekly-sensitive-data-scan" \
  --schedule-frequency-details '{
    "weekly": {
      "dayOfWeek": "MONDAY"
    }
  }' \
  --s3-job-definition '{
    "bucketDefinitions": [{
      "accountId": "123456789012",
      "buckets": ["all-data-bucket"]
    }],
    "scoping": {
      "includes": {
        "and": [{
          "simpleScopeTerm": {
            "comparator": "STARTS_WITH",
            "key": "OBJECT_KEY",
            "values": ["uploads/", "documents/"]
          }
        }]
      }
    }
  }'
```

## Identificadores de Datos Personalizados

### Crear un identificador personalizado para IDs internos

```bash
aws macie2 create-custom-data-identifier \
  --name "internal-employee-id" \
  --description "Matches internal employee ID format EMP-XXXXXX" \
  --regex "EMP-[0-9]{6}" \
  --severity-levels '[
    {"occurrencesThreshold": 1, "severity": "LOW"},
    {"occurrencesThreshold": 10, "severity": "MEDIUM"},
    {"occurrencesThreshold": 50, "severity": "HIGH"}
  ]'
```

### Crear identificador para códigos de proyecto

```bash
aws macie2 create-custom-data-identifier \
  --name "project-code-identifier" \
  --description "Matches project codes in format PRJ-XXXX-XX" \
  --regex "PRJ-[A-Z]{4}-[0-9]{2}" \
  --keywords '["project", "code", "initiative"]' \
  --maximum-match-distance 50
```

## Listas de Permitidos

### Crear una lista de permitidos para suprimir falsos positivos

```bash
aws macie2 create-allow-list \
  --name "test-data-exclusions" \
  --description "Exclude known test data patterns" \
  --criteria '{
    "regex": "TEST-[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{4}"
  }'
```

## Identificadores de Datos Administrados

Macie proporciona más de 300 identificadores de datos administrados que cubren:

| Categoría | Ejemplos |
|-----------|----------|
| **PII** | SSN, números de pasaporte, licencias de conducir, fecha de nacimiento, nombres, direcciones |
| **Financial** | Números de tarjetas de crédito, números de cuentas bancarias, códigos SWIFT |
| **Credentials** | Claves secretas de AWS, claves API, claves privadas SSH, tokens OAuth |
| **Health** | Identificadores HIPAA, números de reclamos de seguro médico |
| **Legal** | Números de identificación fiscal, números de identificación nacional |

## Gestión de Hallazgos

### Listar hallazgos

```bash
# Get sensitive data findings
aws macie2 list-findings \
  --finding-criteria '{
    "criterion": {
      "severity.description": {
        "eq": ["High"]
      },
      "category": {
        "eq": ["CLASSIFICATION"]
      }
    }
  }' \
  --sort-criteria '{"attributeName": "updatedAt", "orderBy": "DESC"}' \
  --max-results 25
```

### Obtener detalles de un hallazgo

```bash
aws macie2 get-findings \
  --finding-ids '["finding-id-1", "finding-id-2"]'
```

### Exportar hallazgos a Security Hub

```bash
# Macie automatically publishes findings to Security Hub
# Verify integration:
aws macie2 get-macie-session --query 'findingPublishingFrequency'
```

## Integración con EventBridge para Respuesta Automatizada

```json
{
  "source": ["aws.macie"],
  "detail-type": ["Macie Finding"],
  "detail": {
    "severity": {
      "description": ["High", "Critical"]
    }
  }
}
```

### Función Lambda para remediación automatizada

```python
import boto3
import json

s3 = boto3.client('s3')
sns = boto3.client('sns')

def lambda_handler(event, context):
    finding = event['detail']
    severity = finding['severity']['description']
    bucket = finding['resourcesAffected']['s3Bucket']['name']
    key = finding['resourcesAffected']['s3Object']['key']
    sensitive_types = [d['type'] for d in finding.get('classificationDetails', {}).get('result', {}).get('sensitiveData', [])]

    if severity in ['High', 'Critical']:
        # Tag the object for review
        s3.put_object_tagging(
            Bucket=bucket,
            Key=key,
            Tagging={
                'TagSet': [
                    {'Key': 'macie-finding', 'Value': severity},
                    {'Key': 'sensitive-data', 'Value': ','.join(sensitive_types)},
                    {'Key': 'requires-review', 'Value': 'true'}
                ]
            }
        )

        # Notify security team
        sns.publish(
            TopicArn='arn:aws:sns:us-east-1:123456789012:security-alerts',
            Subject=f'Macie {severity} Finding: {bucket}/{key}',
            Message=json.dumps({
                'bucket': bucket,
                'key': key,
                'severity': severity,
                'sensitive_data_types': sensitive_types,
                'finding_id': finding['id']
            }, indent=2)
        )

    return {'statusCode': 200}
```

## Despliegue Multicuenta

### Designar la cuenta administradora de Macie

```bash
# From the management account
aws macie2 enable-organization-admin-account \
  --admin-account-id 111111111111
```

### Agregar cuentas miembro

```bash
# From the administrator account
aws macie2 create-member \
  --account '{"accountId": "222222222222", "email": "security@example.com"}'
```

## Monitoreo de Operaciones de Macie

### Estadísticas de uso

```bash
aws macie2 get-usage-statistics \
  --filter-by '[{"comparator": "GT", "key": "accountId", "values": []}]' \
  --sort-by '{"key": "accountId", "orderBy": "ASC"}'
```

### Estado de trabajos de clasificación

```bash
aws macie2 list-classification-jobs \
  --filter-criteria '{"includes": [{"comparator": "EQ", "key": "jobStatus", "values": ["RUNNING"]}]}'
```

## Referencias

- Documentación de AWS Macie: https://docs.aws.amazon.com/macie/
- Precios de AWS Macie
- Tipos de archivo compatibles para análisis con Macie
- Cumplimiento de GDPR y CCPA con Macie
