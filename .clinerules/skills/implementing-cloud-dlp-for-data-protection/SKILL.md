---
name: implementing-cloud-dlp-for-data-protection
description: 'Implementa DLP en la nube usando Amazon Macie, Google Cloud DLP API,
  Microsoft Purview, Azure Information Protection y Nightfall AI para descubrir,
  clasificar, etiquetar, desidentificar y proteger datos sensibles (PII, PHI, datos
  financieros) en almacenamiento en la nube, bases de datos y pipelines. Usar para
  descubrimiento de datos GDPR/HIPAA/PCI DSS, gobernanza de datos en la nube o escaneo
  DLP en CI/CD; no para DLP de endpoints, correo electrónico o nivel de red.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- dlp
- data-protection
- macie
- data-classification
- privacy
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
- MEASURE-2.8
- MEASURE-2.9
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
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

# Implementar DLP en la Nube para Protección de Datos

## Cuándo Usar

- Cuando los marcos de cumplimiento (GDPR, HIPAA, PCI DSS) requieran descubrimiento y protección automatizada de datos sensibles
- Al construir programas de gobernanza de datos que clasifiquen y etiqueten datos en almacenamiento en la nube
- Al implementar controles de prevención de pérdida de datos para pipelines de datos en la nube
- Al auditar entornos en la nube en busca de datos sensibles desprotegidos (PII, PHI, datos financieros)
- Al integrar escaneo DLP en pipelines CI/CD para evitar que datos sensibles lleguen a producción

**No usar** para DLP de endpoints (usar agentes de Microsoft Purview o Symantec DLP), para DLP de correo electrónico (usar Microsoft 365 DLP o Google Workspace DLP), ni para prevención de exfiltración de datos a nivel de red (usar políticas de endpoint VPC y firewalls de red).

## Requisitos Previos

- Amazon Macie habilitado con permisos apropiados sobre buckets S3
- Google Cloud DLP API habilitada (`gcloud services enable dlp.googleapis.com`)
- Azure Information Protection o Microsoft Purview configurado
- Permisos IAM para administración del servicio DLP y acceso a datos
- Conocimiento de las categorías de sensibilidad de datos relevantes para la organización (PII, PHI, PCI, propietarios)

## Flujo de Trabajo

### Paso 1: Desplegar Amazon Macie para Descubrimiento de Datos en S3

Habilitar Macie y configurar trabajos automatizados de descubrimiento de datos sensibles para buckets S3.

```bash
# Enable Amazon Macie
aws macie2 enable-macie

# List all S3 buckets Macie can scan
aws macie2 describe-buckets \
  --query 'buckets[*].[bucketName,classifiableSizeInBytes,unclassifiableObjectCount.total]' \
  --output table

# Create a classification job for specific buckets
aws macie2 create-classification-job \
  --job-type SCHEDULED \
  --name "weekly-pii-scan" \
  --schedule-frequency-details '{"weekly":{"dayOfWeek":"MONDAY"}}' \
  --s3-job-definition '{
    "bucketDefinitions": [{
      "accountId": "ACCOUNT_ID",
      "buckets": ["customer-data-bucket", "analytics-data-lake", "backup-bucket"]
    }],
    "scoping": {
      "includes": {
        "and": [{
          "simpleScopeTerm": {
            "key": "OBJECT_EXTENSION",
            "values": ["csv", "json", "parquet", "txt", "xlsx"],
            "comparator": "EQ"
          }
        }]
      }
    }
  }' \
  --managed-data-identifier-ids '["SSN","CREDIT_CARD_NUMBER","EMAIL_ADDRESS","AWS_CREDENTIALS","PHONE_NUMBER"]'

# Create custom data identifier for internal employee IDs
aws macie2 create-custom-data-identifier \
  --name "EmployeeID" \
  --regex "EMP-[0-9]{6}" \
  --description "Internal employee ID format"

# Check job status and results
aws macie2 list-classification-jobs \
  --query 'items[*].[name,jobStatus,statistics.approximateNumberOfObjectsToProcess]' \
  --output table
```

### Paso 2: Configurar Google Cloud DLP API para Inspección de Datos

Usar Google Cloud DLP para inspeccionar y desidentificar datos sensibles en recursos de GCP.

```bash
# Inspect a Cloud Storage bucket for sensitive data
gcloud dlp inspect-content \
  --content-type=TEXT_PLAIN \
  --min-likelihood=LIKELY \
  --info-types=PHONE_NUMBER,EMAIL_ADDRESS,CREDIT_CARD_NUMBER,US_SOCIAL_SECURITY_NUMBER \
  --storage-type=CLOUD_STORAGE \
  --gcs-uri="gs://sensitive-data-bucket/data/*.csv"

# Create an inspection job for BigQuery
cat > dlp-job.json << 'EOF'
{
  "inspectJob": {
    "storageConfig": {
      "bigQueryOptions": {
        "tableReference": {
          "projectId": "PROJECT_ID",
          "datasetId": "customer_data",
          "tableId": "transactions"
        },
        "sampleMethod": "RANDOM_START",
        "rowsLimit": 10000
      }
    },
    "inspectConfig": {
      "infoTypes": [
        {"name": "CREDIT_CARD_NUMBER"},
        {"name": "US_SOCIAL_SECURITY_NUMBER"},
        {"name": "EMAIL_ADDRESS"},
        {"name": "PHONE_NUMBER"},
        {"name": "PERSON_NAME"}
      ],
      "minLikelihood": "LIKELY",
      "limits": {"maxFindingsPerRequest": 1000}
    },
    "actions": [{
      "saveFindings": {
        "outputConfig": {
          "table": {
            "projectId": "PROJECT_ID",
            "datasetId": "dlp_results",
            "tableId": "findings"
          }
        }
      }
    }]
  }
}
EOF

gcloud dlp jobs create --project=PROJECT_ID --body-from-file=dlp-job.json
```

### Paso 3: Implementar Desidentificación de Datos con Cloud DLP

Configurar transformaciones de desidentificación para enmascarar, tokenizar o censurar datos sensibles.

```python
# deidentify_pipeline.py - De-identify sensitive data using Google Cloud DLP
from google.cloud import dlp_v2

def deidentify_data(project_id, text):
    """De-identify PII in text using Cloud DLP."""
    client = dlp_v2.DlpServiceClient()

    inspect_config = {
        "info_types": [
            {"name": "EMAIL_ADDRESS"},
            {"name": "PHONE_NUMBER"},
            {"name": "CREDIT_CARD_NUMBER"},
            {"name": "US_SOCIAL_SECURITY_NUMBER"},
        ],
        "min_likelihood": dlp_v2.Likelihood.LIKELY,
    }

    deidentify_config = {
        "info_type_transformations": {
            "transformations": [
                {
                    "info_types": [{"name": "EMAIL_ADDRESS"}],
                    "primitive_transformation": {
                        "character_mask_config": {
                            "masking_character": "*",
                            "number_to_mask": 0,
                            "characters_to_ignore": [
                                {"common_characters_to_ignore": "PUNCTUATION"}
                            ],
                        }
                    },
                },
                {
                    "info_types": [{"name": "CREDIT_CARD_NUMBER"}],
                    "primitive_transformation": {
                        "crypto_replace_ffx_fpe_config": {
                            "crypto_key": {
                                "kms_wrapped": {
                                    "wrapped_key": "WRAPPED_KEY_BASE64",
                                    "crypto_key_name": "projects/PROJECT/locations/global/keyRings/dlp/cryptoKeys/tokenization",
                                }
                            },
                            "common_alphabet": "NUMERIC",
                        }
                    },
                },
                {
                    "info_types": [{"name": "US_SOCIAL_SECURITY_NUMBER"}],
                    "primitive_transformation": {
                        "redact_config": {}
                    },
                },
            ]
        }
    }

    item = {"value": text}
    parent = f"projects/{project_id}/locations/global"

    response = client.deidentify_content(
        request={
            "parent": parent,
            "deidentify_config": deidentify_config,
            "inspect_config": inspect_config,
            "item": item,
        }
    )
    return response.item.value
```

### Paso 4: Configurar Azure Information Protection

Configurar etiquetas de sensibilidad y políticas DLP en Microsoft Purview para recursos de Azure.

```powershell
# Connect to Microsoft Purview compliance
Connect-IPPSSession

# Create sensitivity labels
New-Label -DisplayName "Confidential - PII" \
  -Name "Confidential-PII" \
  -Tooltip "Contains personally identifiable information" \
  -ContentType "File, Email"

New-Label -DisplayName "Highly Confidential - Financial" \
  -Name "HighlyConfidential-Financial" \
  -Tooltip "Contains financial data subject to PCI DSS" \
  -ContentType "File, Email"

# Create auto-labeling policy for Azure Storage
New-AutoSensitivityLabelPolicy -Name "Auto-Label-PII" \
  -ExchangeLocation All \
  -SharePointLocation All \
  -OneDriveLocation All \
  -Mode Enable

New-AutoSensitivityLabelRule -Policy "Auto-Label-PII" \
  -Name "Detect-SSN" \
  -ContentContainsSensitiveInformation @{
    Name = "U.S. Social Security Number (SSN)";
    MinCount = 1;
    MinConfidence = 85
  } \
  -ApplySensitivityLabel "Confidential-PII"
```

```bash
# Azure: Configure DLP policy for Storage accounts
az security assessment create \
  --name "storage-sensitive-data" \
  --assessed-resource-type "Microsoft.Storage/storageAccounts"

# Enable Microsoft Defender for Storage with sensitive data threat detection
az security pricing create --name StorageAccounts --tier standard \
  --subplan DefenderForStorageV2 \
  --extensions '[{"name":"SensitiveDataDiscovery","isEnabled":"True"}]'
```

### Paso 5: Integrar DLP en Pipelines de Datos

Agregar escaneo DLP a los flujos ETL y de pipelines de datos para evitar fugas de datos sensibles.

```python
# pipeline_dlp_gate.py - DLP gate for data pipelines
import boto3
import json

macie_client = boto3.client('macie2')
s3_client = boto3.client('s3')

def scan_pipeline_output(bucket, prefix):
    """Scan pipeline output data for sensitive content before promotion."""
    job_response = macie_client.create_classification_job(
        jobType='ONE_TIME',
        name=f'pipeline-scan-{prefix}',
        s3JobDefinition={
            'bucketDefinitions': [{
                'accountId': boto3.client('sts').get_caller_identity()['Account'],
                'buckets': [bucket]
            }],
            'scoping': {
                'includes': {
                    'and': [{
                        'simpleScopeTerm': {
                            'key': 'OBJECT_KEY',
                            'comparator': 'STARTS_WITH',
                            'values': [prefix]
                        }
                    }]
                }
            }
        },
        managedDataIdentifierSelector='ALL'
    )

    return job_response['jobId']

def check_scan_results(job_id):
    """Check if DLP scan found sensitive data."""
    response = macie_client.list_findings(
        findingCriteria={
            'criterion': {
                'classificationDetails.jobId': {'eq': [job_id]},
                'severity.description': {'eq': ['High', 'Critical']}
            }
        }
    )
    return len(response.get('findingIds', [])) > 0

def gate_decision(bucket, prefix):
    """DLP gate: block pipeline if sensitive data found."""
    job_id = scan_pipeline_output(bucket, prefix)
    has_sensitive_data = check_scan_results(job_id)

    if has_sensitive_data:
        return {
            'decision': 'BLOCK',
            'reason': 'Sensitive data detected in pipeline output',
            'action': 'Apply de-identification before promoting to production'
        }
    return {'decision': 'ALLOW', 'reason': 'No sensitive data detected'}
```

### Paso 6: Monitorear Hallazgos DLP y Generar Informes

Agregar hallazgos DLP entre proveedores de nube y generar informes de cumplimiento.

```bash
# Macie: Get finding statistics
aws macie2 get-finding-statistics \
  --group-by "severity.description" \
  --finding-criteria '{"criterion":{"category":{"eq":["CLASSIFICATION"]}}}'

# Macie: List findings by sensitivity type
aws macie2 list-findings \
  --finding-criteria '{
    "criterion": {
      "classificationDetails.result.sensitiveData.category": {"eq": ["PERSONAL_INFORMATION"]},
      "severity.description": {"eq": ["High"]}
    }
  }' \
  --sort-criteria '{"attributeName": "updatedAt", "orderBy": "DESC"}'

# GCP DLP: List job results
gcloud dlp jobs list --project=PROJECT_ID --filter="state=DONE" \
  --format="table(name, createTime, inspectDetails.result.processedBytes, inspectDetails.result.totalEstimatedTransformations)"

# Export Macie findings to S3 for compliance reporting
aws macie2 create-findings-report \
  --finding-criteria '{"criterion":{"category":{"eq":["CLASSIFICATION"]}}}' \
  --sort-criteria '{"attributeName":"severity.score","orderBy":"DESC"}'
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Prevención de Pérdida de Datos (DLP) | Controles y tecnologías de seguridad que detectan y previenen la divulgación no autorizada de datos sensibles desde entornos en la nube |
| Amazon Macie | Servicio de AWS que usa aprendizaje automático para descubrir, clasificar y proteger datos sensibles almacenados en buckets S3 |
| Google Cloud DLP | API de GCP para inspeccionar, clasificar y desidentificar datos sensibles en Cloud Storage, BigQuery y Datastore |
| Desidentificación de Datos | Transformar datos sensibles mediante enmascaramiento, tokenización, cifrado o censura para eliminar características identificativas preservando la utilidad |
| Etiqueta de Sensibilidad | Etiqueta de clasificación aplicada a datos (Confidencial, Altamente Confidencial) que activa la aplicación de políticas DLP y controles de acceso |
| Identificador de Datos Personalizado | Patrón específico de la organización (regex o palabra clave) agregado a los servicios DLP para detectar formatos propietarios de datos sensibles |

## Herramientas y Sistemas

- **Amazon Macie**: Descubrimiento y clasificación de datos sensibles impulsado por ML para S3 con generación automatizada de hallazgos
- **Google Cloud DLP API**: API programable para inspeccionar, clasificar, desidentificar y censurar datos sensibles
- **Microsoft Purview**: Plataforma de gobernanza de datos con etiquetado de sensibilidad, clasificación automática y aplicación de políticas DLP
- **Azure Information Protection**: Servicio de clasificación y etiquetado de datos integrado con Microsoft 365 y almacenamiento de Azure
- **Nightfall AI**: Herramienta DLP de nube de terceros que admite escaneo en aplicaciones SaaS e infraestructura en la nube

## Escenarios Comunes

### Escenario: Descubrir PII en un Lago de Datos S3 Desprotegido

**Contexto**: Una auditoría de cumplimiento revela que el lago de datos S3 del equipo de analítica contiene PII de clientes (nombres, correos, SSN) en archivos CSV sin cifrado ni controles de acceso. La organización debe clasificar todos los datos e implementar controles DLP.

**Enfoque**:
1. Habilitar Macie y crear un trabajo de clasificación único sobre el bucket del lago de datos
2. Revisar los hallazgos de Macie para identificar qué objetos contienen PII y de qué tipo
3. Crear identificadores de datos personalizados para formatos específicos de la organización (IDs de empleado, números de cuenta)
4. Implementar un trabajo semanal programado en Macie para descubrimiento continuo
5. Construir una compuerta en el pipeline de datos que escanee datos nuevos antes de promoverlos al lago de datos
6. Aplicar transformaciones de desidentificación (enmascaramiento de SSN, tokenización de correos) para casos de uso analíticos
7. Configurar políticas de bucket S3 para restringir el acceso a datos clasificados únicamente a roles autorizados

**Errores Comunes**: Macie cobra por GB escaneado. Los grandes lagos de datos pueden generar costos significativos. Usar reglas de alcance para enfocarse en tipos de objeto de alto riesgo (CSV, JSON, Parquet) y excluir formatos seguros conocidos (archivos comprimidos, binarios). La desidentificación debe preservar la utilidad analítica eliminando el riesgo de reidentificación.

## Formato de Salida

```
Cloud DLP Compliance Report
==============================
Organization: Acme Corp
Scan Period: 2026-02-01 to 2026-02-23
Environments: AWS (12 buckets), GCP (3 datasets), Azure (5 storage accounts)

DATA DISCOVERY SUMMARY:
  Total objects/records scanned:    2,847,000
  Objects with sensitive data:        45,200 (1.6%)
  Unique sensitivity categories:      8

SENSITIVE DATA FINDINGS:
  PII (names, emails, phone):       23,400 objects
  Financial (credit cards, bank):     8,700 objects
  Health (PHI, medical records):      3,200 objects
  Credentials (API keys, tokens):     1,400 objects
  Government ID (SSN, passport):      5,800 objects
  Custom (employee ID, account):      2,700 objects

FINDINGS BY SEVERITY:
  Critical:    1,400 (exposed credentials)
  High:       14,200 (unprotected PII/PHI)
  Medium:     18,600 (standard PII)
  Low:        11,000 (non-sensitive patterns)

PROTECTION STATUS:
  Data with encryption at rest:       78%
  Data with access controls:          65%
  Data with sensitivity labels:       12%
  Pipeline data with DLP gates:       30%

REMEDIATION ACTIONS:
  Objects quarantined:                1,400
  De-identification applied:          8,200
  Access controls tightened:         14,200
  Sensitivity labels applied:        45,200
```
