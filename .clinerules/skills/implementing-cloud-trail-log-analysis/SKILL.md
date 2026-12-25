---
name: implementing-cloud-trail-log-analysis
description: 'Implementa el análisis de registros de AWS CloudTrail para monitoreo
  de seguridad, detección de amenazas e investigación forense usando Athena, CloudWatch
  Logs Insights e integración con SIEM para identificar accesos no autorizados, escalada
  de privilegios y actividad sospechosa en API.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- aws
- cloudtrail
- log-analysis
- threat-detection
- forensics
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
- T1068
---

# Implementar Análisis de Registros de CloudTrail

## Cuándo Usar

- Al construir pipelines de monitoreo de seguridad para actividad de API en AWS
- Al investigar incidentes de seguridad para rastrear acciones de atacantes en servicios de AWS
- Cuando el cumplimiento requiere registro de auditoría de todas las operaciones administrativas y de acceso a datos
- Al crear reglas de detección para patrones de ataque conocidos en entornos AWS
- Al establecer el comportamiento base de la API para detección de anomalías

**No usar** para detección de amenazas en tiempo real (usar GuardDuty, que ya analiza CloudTrail), para registro a nivel de aplicación (usar CloudWatch Application Logs), ni para análisis de tráfico de red (usar VPC Flow Logs).

## Requisitos Previos

- CloudTrail habilitado con eventos de administración y opcionalmente eventos de datos en todas las cuentas
- Bucket de S3 configurado como canal de entrega de CloudTrail con políticas de retención apropiadas
- Amazon Athena configurado con tabla de registros de CloudTrail para consultas ad-hoc
- Suscripción a CloudWatch Logs para análisis en tiempo real con Logs Insights
- Integración con SIEM (Splunk, Elastic o Security Lake) para monitoreo en producción

## Flujo de Trabajo

### Paso 1: Configurar CloudTrail para un Registro Integral

Asegurar que CloudTrail capture todos los tipos de eventos relevantes en toda la organización.

```bash
# Create an organization trail (captures all accounts)
aws cloudtrail create-trail \
  --name org-security-trail \
  --s3-bucket-name cloudtrail-logs-org-ACCOUNT \
  --is-organization-trail \
  --is-multi-region-trail \
  --include-global-service-events \
  --enable-log-file-validation \
  --kms-key-id alias/cloudtrail-key \
  --cloud-watch-logs-log-group-arn arn:aws:logs:us-east-1:ACCOUNT:log-group:cloudtrail-org:* \
  --cloud-watch-logs-role-arn arn:aws:iam::ACCOUNT:role/CloudTrailCloudWatchRole

# Start logging
aws cloudtrail start-logging --name org-security-trail

# Enable data events for S3 and Lambda
aws cloudtrail put-event-selectors \
  --trail-name org-security-trail \
  --advanced-event-selectors '[
    {
      "Name": "S3DataEvents",
      "FieldSelectors": [
        {"Field": "eventCategory", "Equals": ["Data"]},
        {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}
      ]
    },
    {
      "Name": "LambdaDataEvents",
      "FieldSelectors": [
        {"Field": "eventCategory", "Equals": ["Data"]},
        {"Field": "resources.type", "Equals": ["AWS::Lambda::Function"]}
      ]
    }
  ]'

# Verify trail configuration
aws cloudtrail describe-trails --trail-name-list org-security-trail
```

### Paso 2: Configurar Athena para el Análisis de Consultas de CloudTrail

Crear una tabla de Athena para consultar registros de CloudTrail con SQL.

```sql
-- Create CloudTrail Athena table
CREATE EXTERNAL TABLE cloudtrail_logs (
  eventVersion STRING,
  userIdentity STRUCT<
    type:STRING, principalId:STRING, arn:STRING,
    accountId:STRING, invokedBy:STRING,
    accessKeyId:STRING, userName:STRING,
    sessionContext:STRUCT<
      attributes:STRUCT<mfaAuthenticated:STRING, creationDate:STRING>,
      sessionIssuer:STRUCT<type:STRING, principalId:STRING, arn:STRING, accountId:STRING, userName:STRING>
    >
  >,
  eventTime STRING,
  eventSource STRING,
  eventName STRING,
  awsRegion STRING,
  sourceIPAddress STRING,
  userAgent STRING,
  errorCode STRING,
  errorMessage STRING,
  requestParameters STRING,
  responseElements STRING,
  additionalEventData STRING,
  requestId STRING,
  eventId STRING,
  readOnly STRING,
  resources ARRAY<STRUCT<arn:STRING, accountId:STRING, type:STRING>>,
  eventType STRING,
  apiVersion STRING,
  recipientAccountId STRING,
  sharedEventId STRING,
  vpcEndpointId STRING
)
PARTITIONED BY (region STRING, year STRING, month STRING, day STRING)
ROW FORMAT SERDE 'org.apache.hive.hcatalog.data.JsonSerDe'
LOCATION 's3://cloudtrail-logs-org-ACCOUNT/AWSLogs/ORG_ID/';

-- Add partitions for recent data
ALTER TABLE cloudtrail_logs ADD
  PARTITION (region='us-east-1', year='2026', month='02', day='23')
  LOCATION 's3://cloudtrail-logs-org-ACCOUNT/AWSLogs/ORG_ID/ACCOUNT/CloudTrail/us-east-1/2026/02/23/';
```

### Paso 3: Ejecutar Consultas de Athena Enfocadas en Seguridad

Ejecutar consultas para detectar patrones de ataque comunes y actividad sospechosa.

```sql
-- Detect console logins without MFA
SELECT eventtime, useridentity.username, sourceipaddress, useridentity.arn
FROM cloudtrail_logs
WHERE eventname = 'ConsoleLogin'
  AND additionalEventData LIKE '%"MFAUsed":"No"%'
  AND errorcode IS NULL
ORDER BY eventtime DESC;

-- Find IAM privilege escalation attempts
SELECT eventtime, useridentity.arn, eventname, errorcode, sourceipaddress
FROM cloudtrail_logs
WHERE eventname IN (
  'CreatePolicyVersion', 'SetDefaultPolicyVersion', 'AttachUserPolicy',
  'AttachRolePolicy', 'PutUserPolicy', 'PutRolePolicy',
  'CreateAccessKey', 'CreateLoginProfile', 'UpdateLoginProfile',
  'PassRole', 'AssumeRole'
)
ORDER BY eventtime DESC
LIMIT 100;

-- Detect CloudTrail tampering
SELECT eventtime, useridentity.arn, eventname, requestparameters, sourceipaddress
FROM cloudtrail_logs
WHERE eventname IN ('StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors')
ORDER BY eventtime DESC;

-- Find API calls from Tor exit nodes or unusual IPs
SELECT eventtime, useridentity.arn, eventname, sourceipaddress, awsregion
FROM cloudtrail_logs
WHERE sourceipaddress NOT LIKE '10.%'
  AND sourceipaddress NOT LIKE '172.%'
  AND sourceipaddress NOT LIKE '192.168.%'
  AND useridentity.type = 'IAMUser'
  AND errorcode IS NULL
GROUP BY eventtime, useridentity.arn, eventname, sourceipaddress, awsregion
ORDER BY eventtime DESC
LIMIT 200;

-- Detect unauthorized API calls (AccessDenied patterns)
SELECT useridentity.arn, eventname, COUNT(*) as denied_count
FROM cloudtrail_logs
WHERE errorcode IN ('AccessDenied', 'UnauthorizedAccess', 'Client.UnauthorizedAccess')
  AND eventtime > date_format(date_add('day', -7, now()), '%Y-%m-%dT%H:%i:%sZ')
GROUP BY useridentity.arn, eventname
HAVING COUNT(*) > 10
ORDER BY denied_count DESC;
```

### Paso 4: Construir Detección en Tiempo Real con CloudWatch Logs Insights

Crear consultas en tiempo real para monitoreo activo de seguridad.

```bash
# Detect root account usage
aws logs start-query \
  --log-group-name cloudtrail-org \
  --start-time $(date -d "24 hours ago" +%s) \
  --end-time $(date +%s) \
  --query-string '
    fields @timestamp, eventName, sourceIPAddress, userAgent
    | filter userIdentity.type = "Root"
    | sort @timestamp desc
  '

# Detect security group changes
aws logs start-query \
  --log-group-name cloudtrail-org \
  --start-time $(date -d "24 hours ago" +%s) \
  --end-time $(date +%s) \
  --query-string '
    fields @timestamp, userIdentity.arn, eventName, requestParameters.groupId, sourceIPAddress
    | filter eventName in ["AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress", "CreateSecurityGroup"]
    | sort @timestamp desc
  '

# Detect new IAM users or access keys created
aws logs start-query \
  --log-group-name cloudtrail-org \
  --start-time $(date -d "24 hours ago" +%s) \
  --end-time $(date +%s) \
  --query-string '
    fields @timestamp, userIdentity.arn, eventName, requestParameters.userName, sourceIPAddress
    | filter eventName in ["CreateUser", "CreateAccessKey", "CreateLoginProfile"]
    | sort @timestamp desc
  '
```

### Paso 5: Crear Filtros de Métricas y Alarmas en CloudWatch

Configurar alertas automatizadas para eventos críticos de seguridad basadas en recomendaciones de CIS Benchmark.

```bash
# CIS 3.1: Unauthorized API calls alarm
aws logs put-metric-filter \
  --log-group-name cloudtrail-org \
  --filter-name unauthorized-api-calls \
  --filter-pattern '{($.errorCode = "*UnauthorizedAccess") || ($.errorCode = "AccessDenied*")}' \
  --metric-transformations '[{"metricName":"UnauthorizedAPICalls","metricNamespace":"CISBenchmark","metricValue":"1"}]'

aws cloudwatch put-metric-alarm \
  --alarm-name cis-unauthorized-api-calls \
  --metric-name UnauthorizedAPICalls --namespace CISBenchmark \
  --statistic Sum --period 300 --threshold 10 \
  --comparison-operator GreaterThanThreshold --evaluation-periods 1 \
  --alarm-actions arn:aws:sns:us-east-1:ACCOUNT:security-alerts

# CIS 3.3: Root account usage alarm
aws logs put-metric-filter \
  --log-group-name cloudtrail-org \
  --filter-name root-account-usage \
  --filter-pattern '{$.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != "AwsServiceEvent"}' \
  --metric-transformations '[{"metricName":"RootAccountUsage","metricNamespace":"CISBenchmark","metricValue":"1"}]'

# CIS 3.4: IAM policy changes alarm
aws logs put-metric-filter \
  --log-group-name cloudtrail-org \
  --filter-name iam-policy-changes \
  --filter-pattern '{($.eventName=CreatePolicy) || ($.eventName=DeletePolicy) || ($.eventName=AttachRolePolicy) || ($.eventName=DetachRolePolicy) || ($.eventName=AttachUserPolicy) || ($.eventName=DetachUserPolicy)}' \
  --metric-transformations '[{"metricName":"IAMPolicyChanges","metricNamespace":"CISBenchmark","metricValue":"1"}]'

# CIS 3.5: CloudTrail configuration changes alarm
aws logs put-metric-filter \
  --log-group-name cloudtrail-org \
  --filter-name cloudtrail-changes \
  --filter-pattern '{($.eventName = StopLogging) || ($.eventName = DeleteTrail) || ($.eventName = UpdateTrail)}' \
  --metric-transformations '[{"metricName":"CloudTrailChanges","metricNamespace":"CISBenchmark","metricValue":"1"}]'
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| CloudTrail | Servicio de AWS que registra las llamadas a API realizadas a servicios de AWS, proporcionando un rastro de auditoría de las acciones realizadas por usuarios, roles y servicios |
| Eventos de Administración (Management Events) | Eventos de CloudTrail para operaciones del plano de control como crear recursos, modificar IAM y configurar servicios |
| Eventos de Datos (Data Events) | Eventos de CloudTrail para operaciones del plano de datos como acceso a objetos S3 e invocaciones de funciones Lambda, proporcionando registro granular de actividad |
| Validación de Archivos de Registro | Función de CloudTrail que crea un archivo resumen (digest) para verificar que los registros no hayan sido manipulados después de la entrega |
| CloudTrail Lake | Lago de datos administrado para eventos de CloudTrail que permite consultas SQL sin gestionar tablas de Athena ni datos en S3 |
| Trail de Organización | Trail único que captura la actividad de API en todas las cuentas de una organización de AWS en un bucket central de S3 |

## Herramientas y Sistemas

- **Amazon Athena**: Motor de consultas SQL sin servidor para analizar registros de CloudTrail almacenados en S3 a escala
- **CloudWatch Logs Insights**: Servicio de consulta de registros en tiempo real para análisis interactivo de CloudTrail de los últimos 30 días
- **CloudTrail Lake**: Lago de datos de eventos administrado con capacidades SQL integradas y retención de 7 años
- **Amazon Security Lake**: Lago de datos de seguridad centralizado que normaliza datos de CloudTrail al formato OCSF para consumo por SIEM
- **AWS CloudTrail**: Servicio principal de registro de auditoría que captura toda la actividad de API en cuentas y servicios de AWS

## Escenarios Comunes

### Escenario: Investigar un Compromiso de Credenciales IAM Mediante CloudTrail

**Contexto**: GuardDuty genera una alerta por `UnauthorizedAccess:IAMUser/MaliciousIPCaller` para la clave de acceso de un desarrollador. El equipo de seguridad necesita rastrear todas las acciones realizadas por la credencial comprometida.

**Enfoque**:
1. Consultar CloudTrail para todos los eventos del AccessKeyId comprometido en todas las regiones
2. Construir una línea de tiempo de llamadas a API para comprender la secuencia del ataque
3. Identificar el punto de acceso inicial (cuándo apareció por primera vez la clave desde una IP maliciosa)
4. Mapear todos los recursos creados, modificados o accedidos por el atacante
5. Verificar mecanismos de persistencia (nuevos usuarios, claves de acceso, funciones Lambda, instancias EC2)
6. Verificar que CloudTrail no haya sido manipulado (buscar eventos StopLogging o UpdateTrail)
7. Documentar la cadena de ataque completa y el alcance del impacto para el informe de respuesta a incidentes

**Errores Comunes**: Los eventos de CloudTrail pueden tardar hasta 15 minutos en aparecer en S3 y CloudWatch Logs. Para visibilidad en tiempo real durante incidentes activos, usar CloudTrail Lake o CloudWatch Logs Insights en lugar de consultas de Athena contra S3. Los ataques entre regiones requieren consultar múltiples particiones de región en Athena.

## Formato de Salida

```
CloudTrail Security Analysis Report
======================================
Account: 123456789012
Analysis Period: 2026-02-16 to 2026-02-23
Trail: org-security-trail (organization-wide)

SECURITY EVENTS DETECTED:
  Root account logins:                  2
  Console logins without MFA:           7
  Privilege escalation attempts:       12
  CloudTrail configuration changes:     0
  Security group modifications:        34
  Unauthorized API calls:             156

HIGH-PRIORITY FINDINGS:
[CT-001] Console Login Without MFA
  User: admin-user
  Time: 2026-02-22T14:30:00Z
  IP: 203.0.113.50
  Action Required: Enforce MFA via IAM policy

[CT-002] IAM Privilege Escalation
  User: dev-user
  Time: 2026-02-23T03:15:00Z
  Events: CreatePolicyVersion -> AttachRolePolicy
  IP: 185.x.x.x (suspicious)
  Action Required: Investigate credential compromise

ALERTING STATUS:
  CIS metric filters configured: 14 / 14
  CloudWatch alarms active: 14 / 14
  Alerts fired (last 7 days): 8
```
