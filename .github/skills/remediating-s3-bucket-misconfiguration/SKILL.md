---
name: remediacion-configuracion-incorrecta-bucket-s3
description: 'Proporciona procedimientos paso a paso para remediar configuraciones
  incorrectas de buckets de Amazon S3 que exponen datos sensibles: habilitar S3 Block
  Public Access, auditar políticas de bucket y ACL, exigir cifrado, configurar registros
  de acceso y desplegar remediación automatizada con AWS Config y Lambda. Úsese cuando
  AWS Config o Security Hub marquen buckets S3 públicos o sin cifrar, o al preparar
  evidencia de auditoría para controles de seguridad de almacenamiento.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-s3
- configuracion-incorrecta-bucket
- exposicion-datos
- bloqueo-acceso-publico
- aws-config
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
- T1573
---

# Remediación de configuración incorrecta de buckets S3

## Cuándo usar

- Cuando AWS Config o Security Hub informen de buckets S3 con acceso público o sin cifrado
- Cuando un escaneo de seguridad revele políticas de bucket S3 que otorgan acceso a `Principal "*"` (todos)
- Al prepararse para una auditoría de protección de datos que requiera evidencia de controles de seguridad de almacenamiento
- Al responder a un incidente de exposición de datos que involucre objetos S3 accesibles públicamente
- Al establecer controles preventivos para la creación de nuevos buckets S3 en una AWS Organization

**No usar** para configuraciones incorrectas de Azure Blob Storage o GCP Cloud Storage, para clasificación de datos en S3 (ver `implementing-cloud-dlp-policy`) ni para análisis de patrones de acceso de S3 no relacionados con seguridad.

## Prerrequisitos

- Cuenta de AWS con permisos administrativos de S3 (`s3:*`, `s3-outposts:*`)
- AWS Config habilitado para evaluar el cumplimiento de los recursos S3
- AWS CloudTrail registrando eventos de datos de S3 para auditoría de acceso
- Macie habilitado para el descubrimiento de datos sensibles en buckets S3

## Flujo de trabajo

### Paso 1: Identificar todos los buckets públicos y mal configurados

Utilice múltiples métodos de detección para identificar buckets S3 con acceso público. Apóyese en reglas de AWS Config, S3 Access Analyzer y Macie en lugar de la inspección manual.

```bash
# Enable S3 Access Analyzer for external access detection
aws accessanalyzer create-analyzer \
  --analyzer-name s3-analyzer \
  --type ACCOUNT

# List all S3 buckets with public access indicators
aws s3api list-buckets --query 'Buckets[*].Name' --output text | while read bucket; do
  public_status=$(aws s3api get-public-access-block --bucket "$bucket" 2>/dev/null)
  if [ $? -ne 0 ]; then
    echo "NO PUBLIC ACCESS BLOCK: $bucket"
  fi
done

# Check bucket policies for public access grants
aws s3api list-buckets --query 'Buckets[*].Name' --output text | while read bucket; do
  policy=$(aws s3api get-bucket-policy --bucket "$bucket" 2>/dev/null)
  if echo "$policy" | grep -q '"Principal":"*"' 2>/dev/null; then
    echo "PUBLIC POLICY DETECTED: $bucket"
  fi
done

# Use AWS Config to find non-compliant buckets
aws configservice get-compliance-details-by-config-rule \
  --config-rule-name s3-bucket-public-read-prohibited \
  --compliance-types NON_COMPLIANT \
  --query 'EvaluationResults[*].EvaluationResultIdentifier.EvaluationResultQualifier.ResourceId'
```

### Paso 2: Habilitar S3 Block Public Access a nivel de cuenta

Aplique los cuatro ajustes de Block Public Access a nivel de cuenta de AWS como red de seguridad. Esto impide que cualquier bucket de la cuenta se vuelva público, independientemente de las políticas o ACL individuales del bucket.

```bash
# Enable account-level Block Public Access (all four settings)
aws s3control put-public-access-block \
  --account-id 123456789012 \
  --public-access-block-configuration '{
    "BlockPublicAcls": true,
    "IgnorePublicAcls": true,
    "BlockPublicPolicy": true,
    "RestrictPublicBuckets": true
  }'

# Verify account-level settings
aws s3control get-public-access-block --account-id 123456789012

# Enable at bucket level for defense in depth
aws s3api put-public-access-block \
  --bucket production-data-bucket \
  --public-access-block-configuration '{
    "BlockPublicAcls": true,
    "IgnorePublicAcls": true,
    "BlockPublicPolicy": true,
    "RestrictPublicBuckets": true
  }'
```

### Paso 3: Auditar y remediar políticas de bucket y ACL

Revise todas las políticas de bucket en busca de declaraciones `Principal` demasiado permisivas y elimine las ACL heredadas. Aplique controles de propiedad de bucket para deshabilitar las ACL por completo.

```bash
# Remove a public bucket policy
aws s3api delete-bucket-policy --bucket exposed-bucket

# Replace with a restrictive policy
aws s3api put-bucket-policy --bucket exposed-bucket --policy '{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyUnencryptedTransport",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::exposed-bucket",
        "arn:aws:s3:::exposed-bucket/*"
      ],
      "Condition": {
        "Bool": {"aws:SecureTransport": "false"}
      }
    },
    {
      "Sid": "AllowOnlyVPCEndpoint",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::exposed-bucket",
        "arn:aws:s3:::exposed-bucket/*"
      ],
      "Condition": {
        "StringNotEquals": {"aws:SourceVpce": "vpce-0abc123def456"}
      }
    }
  ]
}'

# Enforce bucket owner for all objects (disable ACLs)
aws s3api put-bucket-ownership-controls --bucket exposed-bucket \
  --ownership-controls '{"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}'
```

### Paso 4: Exigir cifrado predeterminado

Habilite el cifrado predeterminado en el lado del servidor con AWS KMS o AES-256 para todos los buckets. Agregue una política de bucket que deniegue cargas de objetos sin cifrar.

```bash
# Enable default KMS encryption
aws s3api put-bucket-encryption --bucket production-data-bucket \
  --server-side-encryption-configuration '{
    "Rules": [{
      "ApplyServerSideEncryptionByDefault": {
        "SSEAlgorithm": "aws:kms",
        "KMSMasterKeyID": "arn:aws:kms:us-east-1:123456789012:key/key-id"
      },
      "BucketKeyEnabled": true
    }]
  }'

# Deny unencrypted uploads via bucket policy
aws s3api put-bucket-policy --bucket production-data-bucket --policy '{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyUnencryptedUploads",
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:PutObject",
    "Resource": "arn:aws:s3:::production-data-bucket/*",
    "Condition": {
      "StringNotEquals": {"s3:x-amz-server-side-encryption": ["aws:kms", "AES256"]}
    }
  }]
}'
```

### Paso 5: Habilitar registros de acceso y monitoreo

Configure el registro de acceso al servidor S3 y los eventos de datos de CloudTrail para rastrear todas las operaciones a nivel de objeto. Configure reglas de EventBridge para alertar sobre patrones de acceso sospechosos.

```bash
# Enable server access logging
aws s3api put-bucket-logging --bucket production-data-bucket \
  --bucket-logging-status '{
    "LoggingEnabled": {
      "TargetBucket": "s3-access-logs-bucket",
      "TargetPrefix": "production-data-bucket/"
    }
  }'

# Enable CloudTrail S3 data events
aws cloudtrail put-event-selectors --trail-name management-trail \
  --event-selectors '[{
    "ReadWriteType": "All",
    "DataResources": [{
      "Type": "AWS::S3::Object",
      "Values": ["arn:aws:s3:::production-data-bucket/"]
    }]
  }]'
```

### Paso 6: Desplegar controles preventivos con SCP y Config

Utilice Service Control Policies para impedir que se deshabilite Block Public Access en toda la organización. Despliegue reglas de AWS Config con remediación automática.

```bash
# SCP preventing Block Public Access removal
aws organizations create-policy \
  --name PreventS3PublicAccess \
  --type SERVICE_CONTROL_POLICY \
  --content '{
    "Version": "2012-10-17",
    "Statement": [{
      "Sid": "DenyRemovePublicAccessBlock",
      "Effect": "Deny",
      "Action": [
        "s3:PutBucketPublicAccessBlock",
        "s3:PutAccountPublicAccessBlock"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/SecurityAdmin"}
      }
    }]
  }'
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| S3 Block Public Access | Cuatro configuraciones a nivel de cuenta y de bucket que anulan cualquier política o ACL que otorgue acceso público a recursos S3 |
| Política de bucket | Política de recursos basada en JSON adjunta a un bucket S3 que define quién puede acceder a qué objetos y bajo qué condiciones |
| ACL (Lista de control de acceso) | Mecanismo heredado de acceso a S3 que otorga permisos a nivel de bucket u objeto; debe deshabilitarse mediante `BucketOwnerEnforced` |
| BucketOwnerEnforced | Configuración de control de propiedad que deshabilita todas las ACL en un bucket, convirtiendo al propietario del bucket en la única autoridad de control de acceso |
| Cifrado en el lado del servidor | Cifrado automático de objetos en reposo mediante AES-256 (SSE-S3), AWS KMS (SSE-KMS) o claves proporcionadas por el cliente (SSE-C) |
| Punto de enlace VPC | Conexión privada entre una VPC y S3 que restringe el acceso al bucket al tráfico originado dentro de la VPC |
| S3 Access Analyzer | Capacidad de IAM Access Analyzer que identifica buckets S3 compartidos con entidades externas fuera de la cuenta u organización |

## Herramientas y sistemas

- **AWS Config**: Evalúa el cumplimiento de los buckets S3 frente a reglas administradas y activa la remediación automática para recursos no conformes
- **Amazon Macie**: Descubre y clasifica datos sensibles en buckets S3 para identificar qué configuraciones incorrectas representan el mayor riesgo de exposición
- **IAM Access Analyzer**: Identifica buckets S3 con políticas o ACL que otorgan acceso a entidades principales externas
- **S3 Storage Lens**: Proporciona visibilidad en toda la organización sobre patrones de uso de S3, métricas de acceso y anomalías de seguridad
- **Prowler**: Herramienta de código abierto que verifica configuraciones de seguridad de S3 frente a los puntos de referencia CIS y mejores prácticas

## Escenarios comunes

### Escenario: Brecha de datos por un bucket S3 de lectura pública con PII

**Contexto**: Un investigador de seguridad informa que un bucket S3 que contiene 273.000 archivos PDF de transferencias bancarias es legible públicamente. El bucket fue creado por un desarrollador que necesitaba compartir archivos con un socio externo y configuró la ACL como `public-read`.

**Enfoque**:
1. Habilitar de inmediato Block Public Access en el bucket específico para detener la exposición
2. Revocar todas las ACL públicas aplicando los controles de propiedad `BucketOwnerEnforced`
3. Auditar CloudTrail y los registros de acceso de S3 para determinar qué direcciones IP accedieron a los objetos expuestos
4. Ejecutar Macie en el bucket para clasificar los tipos de PII expuestos y evaluar los requisitos de notificación regulatoria
5. Habilitar Block Public Access a nivel de cuenta para evitar recurrencias en todos los buckets
6. Desplegar una SCP que impida a cualquier entidad principal excepto `SecurityAdmin` modificar los ajustes de Block Public Access
7. Crear un mecanismo de URL prefirmadas o un S3 Access Point para el caso de uso legítimo de compartición con el socio

**Errores frecuentes**: Habilitar Block Public Access sin notificar al equipo que configuró el acceso público interrumpe su flujo de trabajo. No ejecutar el análisis de registros de acceso antes de remediar provoca la pérdida de evidencia sobre quién accedió a los datos expuestos.

## Formato de salida

```
S3 Bucket Security Remediation Report
=======================================
Account: 123456789012
Assessment Date: 2025-02-23
Buckets Scanned: 156

ACCOUNT-LEVEL CONTROLS:
  Block Public Access: ENABLED (all four settings)
  SCP Preventing Removal: DEPLOYED

CRITICAL FINDINGS (Remediated):
  [S3-001] production-uploads - Public READ via ACL
    Status: REMEDIATED - BucketOwnerEnforced applied
    Objects Exposed: 273,412
    Duration of Exposure: 47 days
    Unique External IPs Accessed: 1,247

  [S3-002] analytics-export - Public bucket policy (Principal: *)
    Status: REMEDIATED - Policy replaced with VPC endpoint restriction
    Sensitive Data (Macie): 12,400 objects with PII detected

HIGH FINDINGS:
  [S3-003] 14 buckets missing default encryption
    Status: REMEDIATED - KMS encryption enabled
  [S3-004] 8 buckets without server access logging
    Status: REMEDIATED - Logging enabled to centralized log bucket

SUMMARY:
  Buckets Remediated: 24/156
  Encryption Coverage: 100%
  Access Logging Coverage: 100%
  Block Public Access: 156/156 buckets
```