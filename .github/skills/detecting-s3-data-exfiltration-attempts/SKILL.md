---
name: deteccion-de-intentos-de-exfiltracion-de-datos-en-s3
description: 'Detección de intentos de exfiltración de datos desde buckets de AWS S3
  mediante el análisis de eventos de datos S3 en CloudTrail, VPC Flow Logs, hallazgos
  de GuardDuty, alertas de Amazon Macie y patrones de acceso a S3 para identificar
  descargas masivas no autorizadas y transferencias de datos entre cuentas.

  '
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- seguridad-en-la-nube
- aws
- s3
- exfiltracion-de-datos
- guardduty
- macie
- deteccion-de-amenazas
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1530
- T1567.002
- T1537
- T1119
---

# Detección de intentos de exfiltración de datos en S3

## Cuándo usar

- Cuando GuardDuty detecta patrones anómalos de acceso a S3, como descargas masivas desde direcciones IP inusuales
- Al investigar una sospecha de brecha de datos que involucra datos sensibles almacenados en S3
- Al crear reglas de detección para el monitoreo de prevención de pérdida de datos (DLP) en S3
- Al responder a alertas de Macie sobre acceso o movimiento de datos sensibles
- Cuando el cumplimiento normativo requiere monitorear y registrar todo acceso a almacenes de datos clasificados

**No usar** para prevenir la exfiltración de datos (use políticas de bucket de S3, puntos finales de VPC y SCP), para clasificación de datos (use trabajos de descubrimiento de Amazon Macie) ni para detección de exfiltración a nivel de red (use VPC Flow Logs con herramientas de análisis de red).

## Prerrequisitos

- CloudTrail configurado con registro de eventos de datos de S3 (`GetObject`, `PutObject`, `CopyObject`)
- GuardDuty habilitado con la función S3 Protection activada
- Amazon Macie habilitado para el descubrimiento de datos sensibles en los buckets objetivo
- CloudWatch Logs o Athena para consultar registros de CloudTrail a escala
- Políticas de punto final de VPC configuradas para el monitoreo de acceso a S3

## Flujo de trabajo

### Paso 1: Habilitar el registro de eventos de datos de S3 en CloudTrail

Configurar CloudTrail para capturar todas las operaciones a nivel de objeto de S3 para análisis forense.

```bash
# Enable S3 data events on an existing trail
aws cloudtrail put-event-selectors \
  --trail-name management-trail \
  --event-selectors '[{
    "ReadWriteType": "All",
    "IncludeManagementEvents": true,
    "DataResources": [{
      "Type": "AWS::S3::Object",
      "Values": ["arn:aws:s3:::sensitive-data-bucket/", "arn:aws:s3:::customer-records/"]
    }]
  }]'

# Verify data event configuration
aws cloudtrail get-event-selectors --trail-name management-trail \
  --query 'EventSelectors[*].DataResources' --output json

# Enable GuardDuty S3 Protection
aws guardduty update-detector \
  --detector-id $(aws guardduty list-detectors --query 'DetectorIds[0]' --output text) \
  --data-sources '{"S3Logs":{"Enable":true}}'
```

### Paso 2: Consultar CloudTrail en busca de patrones anómalos de acceso a S3

Analizar los registros de CloudTrail para detectar actividad de descarga masiva, horarios de acceso inusuales e IP de origen desconocidas.

```bash
# Athena query: Top S3 downloaders by volume in last 24 hours
cat << 'EOF'
SELECT
  useridentity.arn as principal,
  sourceipaddress,
  COUNT(*) as request_count,
  SUM(CAST(json_extract_scalar(requestparameters, '$.bytesTransferredOut') AS bigint)) as bytes_downloaded
FROM cloudtrail_logs
WHERE eventname = 'GetObject'
  AND eventsource = 's3.amazonaws.com'
  AND eventtime > date_add('hour', -24, now())
GROUP BY useridentity.arn, sourceipaddress
ORDER BY request_count DESC
LIMIT 50
EOF

# CloudWatch Logs Insights: S3 GetObject requests from unusual IPs
aws logs start-query \
  --log-group-name cloudtrail-logs \
  --start-time $(date -d "24 hours ago" +%s) \
  --end-time $(date +%s) \
  --query-string '
    fields @timestamp, userIdentity.arn, sourceIPAddress, requestParameters.bucketName, requestParameters.key
    | filter eventName = "GetObject"
    | stats count() as requestCount by sourceIPAddress, userIdentity.arn
    | sort requestCount desc
    | limit 25
  '

# Detect cross-account copies (potential exfiltration)
aws logs start-query \
  --log-group-name cloudtrail-logs \
  --start-time $(date -d "7 days ago" +%s) \
  --end-time $(date +%s) \
  --query-string '
    fields @timestamp, userIdentity.arn, sourceIPAddress, requestParameters.bucketName
    | filter eventName in ["CopyObject", "ReplicateObject", "UploadPart"]
    | filter userIdentity.accountId != "OUR_ACCOUNT_ID"
    | sort @timestamp desc
    | limit 100
  '
```

### Paso 3: Revisar hallazgos de S3 en GuardDuty

Comprobar tipos de hallazgos específicos de S3 en GuardDuty que indiquen actividad de exfiltración.

```bash
# List active S3 exfiltration-related findings
aws guardduty list-findings \
  --detector-id $(aws guardduty list-detectors --query 'DetectorIds[0]' --output text) \
  --finding-criteria '{
    "Criterion": {
      "type": {
        "Eq": [
          "Exfiltration:S3/MaliciousIPCaller",
          "Exfiltration:S3/ObjectRead.Unusual",
          "Discovery:S3/MaliciousIPCaller.Custom",
          "Discovery:S3/BucketEnumeration.Unusual",
          "UnauthorizedAccess:S3/MaliciousIPCaller.Custom",
          "UnauthorizedAccess:S3/TorIPCaller",
          "Impact:S3/AnomalousBehavior.Delete"
        ]
      }
    }
  }' --output json

# Get detailed finding information
aws guardduty get-findings \
  --detector-id $(aws guardduty list-detectors --query 'DetectorIds[0]' --output text) \
  --finding-ids FINDING_IDS \
  --query 'Findings[*].{Type:Type,Severity:Severity,Resource:Resource.S3BucketDetails[0].Name,Action:Service.Action}' \
  --output table
```

### Paso 4: Analizar hallazgos de Macie por acceso a datos sensibles

Revisar los hallazgos de Macie para correlacionar la sensibilidad de los datos con las anomalías de acceso.

```bash
# List Macie findings for sensitive data exposure
aws macie2 list-findings \
  --finding-criteria '{
    "criterion": {
      "category": {"eq": ["CLASSIFICATION"]},
      "severity.description": {"eq": ["High", "Critical"]}
    }
  }' \
  --sort-criteria '{"attributeName": "updatedAt", "orderBy": "DESC"}' \
  --max-results 25

# Get detailed finding with data classification
aws macie2 get-findings \
  --finding-ids FINDING_IDS \
  --query 'findings[*].{Type:type,Severity:severity.description,Bucket:resourcesAffected.s3Bucket.name,SensitiveDataTypes:classificationDetails.result.sensitiveData[*].category}' \
  --output table

# Run a sensitive data discovery job on target bucket
aws macie2 create-classification-job \
  --job-type ONE_TIME \
  --name "exfiltration-investigation" \
  --s3-job-definition '{
    "bucketDefinitions": [{
      "accountId": "ACCOUNT_ID",
      "buckets": ["sensitive-data-bucket"]
    }]
  }'
```

### Paso 5: Crear reglas de detección automatizadas

Crear alarmas de CloudWatch y reglas de EventBridge para la detección de exfiltración en tiempo real.

```bash
# CloudWatch metric filter for high-volume S3 downloads
aws logs put-metric-filter \
  --log-group-name cloudtrail-logs \
  --filter-name s3-bulk-download \
  --filter-pattern '{$.eventName = "GetObject" && $.eventSource = "s3.amazonaws.com"}' \
  --metric-transformations '[{
    "metricName": "S3GetObjectCount",
    "metricNamespace": "SecurityMetrics",
    "metricValue": "1",
    "defaultValue": 0
  }]'

# Alarm for anomalous download volume (>1000 objects/hour)
aws cloudwatch put-metric-alarm \
  --alarm-name s3-exfiltration-alert \
  --metric-name S3GetObjectCount \
  --namespace SecurityMetrics \
  --statistic Sum \
  --period 3600 \
  --threshold 1000 \
  --comparison-operator GreaterThanThreshold \
  --evaluation-periods 1 \
  --alarm-actions arn:aws:sns:us-east-1:ACCOUNT:security-alerts

# EventBridge rule for GuardDuty S3 findings
aws events put-rule \
  --name guardduty-s3-exfiltration \
  --event-pattern '{
    "source": ["aws.guardduty"],
    "detail-type": ["GuardDuty Finding"],
    "detail": {
      "type": [{"prefix": "Exfiltration:S3/"}]
    }
  }'
```

### Paso 6: Implementar controles preventivos

Desplegar políticas de bucket y políticas de punto final de VPC para restringir las rutas de movimiento de datos.

```bash
# VPC endpoint policy restricting S3 access to specific buckets
aws ec2 modify-vpc-endpoint \
  --vpc-endpoint-id vpce-ENDPOINT_ID \
  --policy-document '{
    "Statement": [{
      "Sid": "RestrictToOwnBuckets",
      "Effect": "Allow",
      "Principal": "*",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": ["arn:aws:s3:::approved-bucket-1/*", "arn:aws:s3:::approved-bucket-2/*"]
    }]
  }'

# Bucket policy denying access from outside the VPC
aws s3api put-bucket-policy --bucket sensitive-data-bucket --policy '{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyNonVpcAccess",
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::sensitive-data-bucket/*",
    "Condition": {
      "StringNotEquals": {
        "aws:sourceVpce": "vpce-ENDPOINT_ID"
      }
    }
  }]
}'
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| Eventos de datos S3 | Registro a nivel de objeto de CloudTrail que captura llamadas API GetObject, PutObject, DeleteObject y CopyObject con detalles de la solicitud |
| GuardDuty S3 Protection | Función de detección de amenazas que analiza los eventos de datos S3 de CloudTrail para identificar patrones de acceso anómalos e intentos de exfiltración |
| Amazon Macie | Servicio de seguridad de datos que descubre y clasifica datos sensibles en S3 y genera hallazgos por riesgos de exposición de datos |
| Política de punto final de VPC | Política de control de acceso en un punto final de VPC de S3 que restringe qué buckets y acciones pueden accederse a través del punto final |
| Exfiltración de datos | Transferencia no autorizada de datos desde el almacenamiento S3 de una organización hacia una ubicación externa controlada por un atacante |
| Detección de comportamiento anómalo | Identificación basada en aprendizaje automático de patrones de acceso a S3 que se desvían de las líneas base establecidas para una entidad principal |

## Herramientas y sistemas

- **AWS CloudTrail**: Registro de auditoría de operaciones a nivel de objeto de S3 para análisis forense y detección de anomalías
- **Amazon GuardDuty**: Detección de amenazas basada en ML con tipos de hallazgos específicos de S3 para exfiltración y acceso no autorizado
- **Amazon Macie**: Descubrimiento y clasificación de datos sensibles para correlacionar anomalías de acceso con la sensibilidad de los datos
- **Amazon Athena**: Motor de consultas SQL para analizar registros de CloudTrail a escala e identificar patrones de descarga masiva
- **CloudWatch Logs Insights**: Análisis de registros en tiempo real para crear consultas de detección sobre datos de CloudTrail

## Escenarios comunes

### Escenario: Credenciales IAM comprometidas usadas para descarga masiva de datos en S3

**Contexto**: GuardDuty informa un hallazgo `Exfiltration:S3/ObjectRead.Unusual` que indica que la clave de acceso de un desarrollador está descargando miles de objetos de un bucket de datos sensibles a las 3 AM desde una dirección IP en un país extranjero.

**Enfoque**:
1. Desactivar inmediatamente la clave de acceso comprometida
2. Consultar CloudTrail para todas las acciones de S3 realizadas por la entidad principal comprometida en las últimas 72 horas
3. Identificar qué buckets y objetos fueron accedidos usando consultas de Athena
4. Contrastar los objetos accedidos con las clasificaciones de Macie para evaluar la sensibilidad de los datos
5. Buscar llamadas CopyObject hacia cuentas externas (exfiltración entre cuentas)
6. Revisar cómo se comprometieron las credenciales (escaneo con TruffleHog, investigación de phishing)
7. Implementar políticas de punto final de VPC para restringir el acceso futuro a S3 a rutas de red aprobadas

**Errores comunes**: Los eventos de datos S3 de CloudTrail pueden generar un volumen masivo de registros. Utilice Athena con tablas particionadas en lugar de CloudWatch Logs Insights para consultas que abarquen más de 24 horas. El aprendizaje de la línea base de GuardDuty requiere de 7 a 14 días, por lo que las cuentas nuevas pueden generar falsos positivos para patrones de acceso normales.

## Formato de salida

```
S3 Data Exfiltration Investigation Report
============================================
Account: 123456789012
Detection Source: GuardDuty Exfiltration:S3/ObjectRead.Unusual
Investigation Date: 2026-02-23

INCIDENT TIMELINE:
  2026-02-23 02:47 UTC - First anomalous GetObject from 185.x.x.x
  2026-02-23 02:47-04:12 UTC - 12,847 GetObject requests
  2026-02-23 04:15 UTC - GuardDuty finding generated
  2026-02-23 04:20 UTC - PagerDuty alert received by SOC
  2026-02-23 04:25 UTC - Access key deactivated

COMPROMISED PRINCIPAL:
  ARN: arn:aws:iam::123456789012:user/developer-jane
  Access Key: AKIA...WXYZ
  Source IP: 185.x.x.x (Tor exit node)

DATA IMPACT ASSESSMENT:
  Buckets accessed: 3
  Objects downloaded: 12,847
  Total data volume: 4.7 GB
  Sensitive data types: PII (SSN, email), Financial (credit card)
  Macie severity: CRITICAL

CONTAINMENT ACTIONS:
  [x] Access key deactivated
  [x] User password reset and MFA re-enrolled
  [x] VPC endpoint policy applied to sensitive buckets
  [x] Bucket policy restricting to VPC-only access
  [x] TruffleHog scan initiated on developer repositories
```