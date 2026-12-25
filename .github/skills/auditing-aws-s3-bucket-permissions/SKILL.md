---
name: auditoría AWS S3 Bucket Permissions
description: 'Auditar sistemáticamente permisos de buckets S3 de AWS a identificar buckets accesibles públicamente, ACLs demasiado permisivas, políticas de bucket mal configuradas, y ausencia de configuraciones de cifrado mediante AWS CLI, S3audit, y Prowler para garantizar controles de acceso con principio de menor privilegio.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- aws
- s3
- bucket-permissions
- data-protection
- access-control
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1530
- T1619
- T1078.004
- T1537
- T1567.002
---
# Auditoría AWS S3 Bucket Permissions

## Cuándo usarlo

- Cuando se realiza una evaluación de seguridad en entornos de AWS a identificar datos expuestos públicamente
- Cuando se onborda una nueva cuenta de AWS y se establece una base de seguridad para recursos de almacenamiento
- Cuando se responde a una alerta sobre posible exposición de datos S3 de AWS Trusted Advisor o Security Hub
- Cuando los marcos de cumplimiento (SOC 2, PCI DSS, HIPAA) requieren revisiones periódicas de controles de acceso a datos
- Cuando un incidente o compromiso de credenciales exige revisar inmediatamente todos los recursos S3 accesibles

**No usar** para auditoría de almacenamiento objeto no-AWS (usar herramientas específicas del proveedor), para supervisión en tiempo real (usar notificaciones de eventos S3 con Lambda), o para auditoría de patrones de acceso a S3 (usar análisis de acceso S3 o eventos de CloudTrail de S3).

## Requisitos previos

- AWS CLI v2 configurado con credenciales que tengan permisos `s3:GetBucketPolicy`, `s3:GetBucketAcl`, `s3:GetBucketPublicAccessBlock`, `s3:GetEncryptionConfiguration`, y `s3:ListAllMyBuckets`
- Prowler instalado (`pip install prowler`) para comprobaciones automatizadas del benchmark CIS
- S3audit o herramienta similar de enumeración para detección rápida de buckets públicos
- Acceso a AWS Organizations si se realiza auditoría en múltiples cuentas
- Python 3.8+ con boto3 para scripts personalizados de auditoría

## Flujo de trabajo

### Paso 1: Enumerar todos los S3 Buckets y Configuración de Bloqueo Público a Nivel de Cuenta

Comprobar primero las configuraciones de bloqueo público a nivel de cuenta, luego listar todos los buckets con sus regiones.

```bash
# Check account-level S3 Block Public Access settings
aws s3control get-public-access-block \
  --account-id $(aws sts get-caller-identity --query Account --output text) \
  --output json

# List all buckets with creation dates
aws s3api list-buckets \
  --query 'Buckets[*].[Name,CreationDate]' \
  --output table

# Get bucket regions for each bucket
for bucket in $(aws s3api list-buckets --query 'Buckets[*].Name' --output text); do
  region=$(aws s3api get-bucket-location --bucket "$bucket" --query 'LocationConstraint' --output text)
  echo "$bucket -> ${region:-us-east-1}"
done
```

### Paso 2: Comprobar el Bloqueo Público y la Configuración de ACL de cada Bucket

Iterar sobre todos los buckets para evaluar su configuración individual de bloqueo público y permisos de ACL.

```bash
# Check per-bucket Block Public Access settings
for bucket in $(aws s3api list-buckets --query 'Buckets[*].Name' --output text); do
  echo "=== $bucket ==="
  aws s3api get-public-access-block --bucket "$bucket" 2>/dev/null || echo "  No Block Public Access configured"

  # Check ACL for public grants
  aws s3api get-bucket-acl --bucket "$bucket" \
    --query 'Grants[?Grantee.URI==`http://acs.amazonaws.com/groups/global/AllUsers` || Grantee.URI==`http://acs.amazonaws.com/groups/global/AuthenticatedUsers`]' \
    --output json
done
```

### Paso 3: Analizar Políticas de Bucket para Acceso Demasiado Permisible

Revisar las políticas de bucket en busca de principios comodines, condiciones faltantes, y declaraciones que permiten acceso amplio.

```bash
# Extract and analyze bucket policies
for bucket in $(aws s3api list-buckets --query 'Buckets[*].Name' --output text); do
  policy=$(aws s3api get-bucket-policy --bucket "$bucket" --output text 2>/dev/null)
  if [ -n "$policy" ]; then
    echo "=== $bucket policy ==="
    echo "$policy" | python3 -c "
import json, sys
policy = json.load(sys.stdin)
for stmt in policy.get('Statement', []):
    principal = stmt.get('Principal', {})
    effect = stmt.get('Effect', '')
    if principal == '*' or principal == {'AWS': '*'}:
        print(f'  WARNING: {effect} with wildcard principal')
        print(f'  Actions: {stmt.get(\"Action\", \"\")}')
        print(f'  Condition: {stmt.get(\"Condition\", \"NONE\")}')
"
  fi
done
```

### Paso 4: Verificar Configuración de Cifrado y Versionamiento

Comprobar que todos los buckets tengan cifrado server-side habilitado y versionamiento configurado para protección de datos.

```bash
# Check encryption and versioning status for all buckets
for bucket in $(aws s3api list-buckets --query 'Buckets[*].Name' --output text); do
  echo "=== $bucket ==="

  # Encryption configuration
  aws s3api get-bucket-encryption --bucket "$bucket" 2>/dev/null \
    && echo "  Encryption: ENABLED" \
    || echo "  Encryption: DISABLED"

  # Versioning status
  aws s3api get-bucket-versioning --bucket "$bucket" \
    --query 'Status' --output text

  # Logging status
  aws s3api get-bucket-logging --bucket "$bucket" \
    --query 'LoggingEnabled' --output text 2>/dev/null
done
```

### Paso 5: Ejecutar Comprobaciones Específicas de S3 en Prowler

Ejecutar las comprobaciones específicas de S3 en Prowler alineadas con el benchmark CIS AWS Foundations.

```bash
# Run Prowler S3-specific checks
prowler aws \
  --checks s3_bucket_public_access \
           s3_bucket_default_encryption \
           s3_bucket_policy_public_write_access \
           s3_bucket_server_access_logging_enabled \
           s3_bucket_versioning_enabled \
           s3_bucket_acl_prohibited \
  -M json-ocsf \
  -o ./prowler-s3-audit/

# View summary
prowler aws --checks s3 -M csv -o ./prowler-s3-audit/
```

### Paso 6: Usar IAM Access Analyzer para Hallazgos Públicos y Cross-Account

Utilizar IAM Access Analyzer para identificar buckets compartidos externamente o públicamente.

```bash
# List Access Analyzer findings for S3
aws accessanalyzer list-findings \
  --analyzer-arn $(aws accessanalyzer list-analyzers --query 'analyzers[0].arn' --output text) \
  --filter '{"resourceType": {"eq": ["AWS::S3::Bucket"]}}' \
  --query 'findings[*].[resource,status,condition,principal]' \
  --output table

# Create an analyzer if one does not exist
aws accessanalyzer create-analyzer \
  --analyzer-name s3-access-audit \
  --type ACCOUNT
```

### Paso 7: Generar Informe de Auditoría y Aplicar Remedios

Compilar hallazgos en un informe accionable y aplicar remedios para problemas críticos.

```bash
# Quick remediation: Enable Block Public Access on a bucket
aws s3api put-public-access-block \
  --bucket TARGET_BUCKET \
  --public-access-block-configuration \
  'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'

# Enable default encryption with SSE-S3
aws s3api put-bucket-encryption \
  --bucket TARGET_BUCKET \
  --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms","KMSMasterKeyID":"alias/aws/s3"},"BucketKeyEnabled":true}]}'

# Enable versioning
aws s3api put-bucket-versioning \
  --bucket TARGET_BUCKET \
  --versioning-configuration Status=Enabled
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Bloqueo Público de S3 | Configuraciones a nivel de cuenta y bucket que anulan ACLs y políticas para prevenir acceso público independientemente de las configuraciones individuales del recurso |
| Política de Bucket | Políticas JSON adjuntas al bucket que definen quién puede acceder al bucket y qué acciones pueden realizar |
| ACL (Lista de Control de Acceso) | Mecanismo heredado de S3 para controlar permisos asignando permisos a cuentas AWS o grupos predefinidos como AllUsers o AuthenticatedUsers |
| IAM Access Analyzer | Servicio nativo de AWS que analiza políticas de recursos para identificar recursos compartidos con entidades externas o públicos |
| Cifrado Server-Side | Cifrado aplicado por S3 en el nivel del objeto mediante SSE-S3, SSE-KMS, o SSE-C antes de escribir los datos en disco |
| CIS AWS Foundations Benchmark | Estándar de mejores prácticas de seguridad del Center for Internet Security con controles específicos para configuración de buckets S3 |

## Herramientas y Sistemas

- **AWS CLI**: Interfaz principal para consultar configuraciones de buckets S3, políticas, ACLs, y configuraciones de cifrado
- **Prowler**: Herramienta de seguridad open-source con más de 50 comprobaciones específicas de S3 alineadas a controles CIS, PCI DSS, y HIPAA
- **IAM Access Analyzer**: Servicio nativo de AWS para supervisión continua de políticas de recursos que otorgan acceso externo
- **S3audit**: Herramienta ligera para enumeración rápida de buckets públicos en una cuenta
- **ScoutSuite**: Herramienta de auditoría multi-cloud que recopila datos de configuración S3 y genera informes HTML con puntuaciones de riesgo

## Escenarios Comunes

### Escenario: Identificar un Bucket Público Conteniendo Datos del Cliente

**Contexto**: Un ingeniero de seguridad recibe una alerta de Trusted Advisor sobre un bucket S3 accesible públicamente. El bucket fue creado por un equipo de desarrollo para una demo y nunca se bloqueó.

**Enfoque**:
1. Ejecutar `aws s3api get-bucket-acl` y encontrar la asignación a `AllUsers` con permiso `READ`
2. Comprobar `get-bucket-policy` y descubrir una política con `Principal: "*"` y `s3:GetObject`
3. Confirmar que el bloqueo público está deshabilitado en el bucket o a nivel de cuenta
4. Enumerar el contenido del bucket para evaluar la sensibilidad de los datos
5. Habilitar inmediatamente el bloqueo público en el bucket
6. Revisar eventos S3 de CloudTrail para determinar si hubo acceso no autorizado
7. Informar sobre el hallazgo con cronología, inventario de datos y confirmación de remedio

**Errores comunes**: Permitir el bloqueo público puede romper aplicaciones que intencionalmente sirven contenido públicamente (sitios estáticos). Siempre verifique el uso previsto del bucket antes de aplicar restricciones. Compruebe si hay distribuciones CloudFront u otros servicios que dependan del acceso público del bucket.

## Formato de Salida

```
S3 Bucket Permissions Audit Report
=====================================
Account: 123456789012 (Production)
Date: 2026-02-23
Auditor: Security Engineering Team
Total Buckets: 47

ACCOUNT-LEVEL SETTINGS:
  Block Public Access: ENABLED (all four settings)

CRITICAL FINDINGS:
[S3-001] Public Read Access via ACL
  Bucket: marketing-assets-prod
  Issue: AllUsers group granted READ permission via ACL
  Risk: Any internet user can list and download bucket contents
  Data Sensitivity: Contains customer-facing but non-sensitive marketing assets
  Remediation: Remove AllUsers ACL grant, enable Block Public Access

[S3-002] Wildcard Principal in Bucket Policy
  Bucket: data-exchange-partner
  Issue: Policy allows s3:GetObject with Principal "*" and no VPC/IP condition
  Risk: Intended for partner access but accessible to anyone with the bucket name
  Remediation: Add aws:SourceVpce or aws:SourceIp condition to restrict access

SUMMARY:
  Buckets with public access:           3 / 47
  Buckets without encryption:           5 / 47
  Buckets without versioning:          12 / 47
  Buckets without access logging:      18 / 47
  Buckets with overly broad policies:   7 / 47
```