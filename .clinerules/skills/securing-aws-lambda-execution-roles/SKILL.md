---
name: aseguramiento-de-roles-de-ejecucion-de-aws-lambda
description: 'Refuerza los roles de ejecución de AWS Lambda escribiendo políticas IAM de privilegio mínimo,
  aplicando límites de permisos, restringiendo políticas basadas en recursos, validando
  permisos con IAM Access Analyzer e imponiendo el alcance de roles mediante SCP. Úsese
  al desplegar nuevas funciones Lambda, remediar roles de Lambda excesivamente permisivos encontrados
  en una auditoría o construir plantillas reutilizables de roles IAM de privilegio mínimo para equipos
  serverless.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-en-la-nube
- aws
- lambda
- iam
- privilegio-minimo
- roles-de-ejecucion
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

# Aseguramiento de Roles de Ejecución de AWS Lambda

## Cuándo Usar

- Al desplegar nuevas funciones Lambda y definir sus roles de ejecución de IAM
- Al remediar roles de Lambda excesivamente permisivos descubiertos durante auditorías de seguridad
- Al implementar patrones de acceso de privilegio mínimo para arquitecturas serverless
- Al construir plantillas reutilizables de IAM para funciones Lambda entre equipos
- Cuando Security Hub o Prowler reportan funciones Lambda con permisos excesivos

**No usar** para asegurar la invocación de funciones Lambda (use políticas basadas en recursos y autorizadores de API Gateway), para seguridad del código Lambda (use herramientas SAST) ni para seguridad de red de Lambda (use configuración de VPC y grupos de seguridad).

## Requisitos Previos

- Permisos de IAM para creación de políticas, modificación de roles y operaciones de Access Analyzer
- AWS IAM Access Analyzer habilitado en la cuenta
- Eventos de datos de CloudTrail habilitados para Lambda para capturar el uso real de la API
- Funciones Lambda existentes para auditar y delimitar permisos
- Comprensión de las interacciones de servicios de AWS requeridas por cada función

## Flujo de Trabajo

### Paso 1: Auditar los Permisos Actuales de los Roles de Ejecución de Lambda

Enumere todas las funciones Lambda y sus roles de IAM asociados para identificar funciones con privilegios excesivos.

```bash
# List all Lambda functions with their execution roles
aws lambda list-functions \
  --query 'Functions[*].[FunctionName,Role]' --output table

# For each function, analyze attached policies
for func in $(aws lambda list-functions --query 'Functions[*].FunctionName' --output text); do
  role_arn=$(aws lambda get-function-configuration --function-name "$func" --query 'Role' --output text)
  role_name=$(echo "$role_arn" | awk -F'/' '{print $NF}')
  echo "=== $func -> $role_name ==="

  # Check for AWS managed policies (often too broad)
  aws iam list-attached-role-policies --role-name "$role_name" \
    --query 'AttachedPolicies[*].[PolicyName,PolicyArn]' --output table

  # Check inline policies
  for policy in $(aws iam list-role-policies --role-name "$role_name" --query 'PolicyNames' --output text); do
    echo "  Inline: $policy"
    aws iam get-role-policy --role-name "$role_name" --policy-name "$policy" \
      --query 'PolicyDocument' --output json
  done
done
```

### Paso 2: Analizar el Uso Real de la API con CloudTrail

Utilice CloudTrail e IAM Access Analyzer para determinar qué acciones de API utiliza realmente la función.

```bash
# Query CloudTrail for actual API calls made by a Lambda execution role
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=Username,AttributeValue=LAMBDA_ROLE_NAME \
  --start-time 2026-01-23T00:00:00Z \
  --end-time 2026-02-23T00:00:00Z \
  --query 'Events[*].[EventTime,EventName,EventSource]' \
  --output table | sort -k2 | uniq -f1

# Use IAM Access Analyzer policy generation (based on CloudTrail activity)
aws accessanalyzer start-policy-generation \
  --policy-generation-details '{
    "principalArn": "arn:aws:iam::ACCOUNT:role/lambda-execution-role",
    "cloudTrailDetails": {
      "trailArn": "arn:aws:cloudtrail:us-east-1:ACCOUNT:trail/management-trail",
      "startTime": "2026-01-23T00:00:00Z",
      "endTime": "2026-02-23T00:00:00Z"
    }
  }'

# Check the generated policy
aws accessanalyzer get-generated-policy \
  --job-id JOB_ID \
  --query 'generatedPolicyResult.generatedPolicies[*].policy'
```

### Paso 3: Crear Políticas de Ejecución de Privilegio Mínimo

Construya políticas de IAM delimitadas que otorguen únicamente las acciones y recursos específicos que cada función necesita.

```bash
# Example: Scoped policy for a function that reads from S3 and writes to DynamoDB
cat > lambda-scoped-policy.json << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadInputBucket",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::input-data-bucket",
        "arn:aws:s3:::input-data-bucket/*"
      ]
    },
    {
      "Sid": "WriteDynamoDB",
      "Effect": "Allow",
      "Action": [
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:BatchWriteItem"
      ],
      "Resource": "arn:aws:dynamodb:us-east-1:ACCOUNT:table/results-table"
    },
    {
      "Sid": "CloudWatchLogs",
      "Effect": "Allow",
      "Action": [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ],
      "Resource": "arn:aws:logs:us-east-1:ACCOUNT:log-group:/aws/lambda/my-function:*"
    }
  ]
}
EOF

# Create the policy
aws iam create-policy \
  --policy-name lambda-my-function-policy \
  --policy-document file://lambda-scoped-policy.json

# Create execution role with scoped trust policy
cat > lambda-trust-policy.json << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Service": "lambda.amazonaws.com"},
    "Action": "sts:AssumeRole",
    "Condition": {
      "StringEquals": {
        "aws:SourceAccount": "ACCOUNT_ID"
      }
    }
  }]
}
EOF

aws iam create-role \
  --role-name lambda-my-function-role \
  --assume-role-policy-document file://lambda-trust-policy.json

aws iam attach-role-policy \
  --role-name lambda-my-function-role \
  --policy-arn arn:aws:iam::ACCOUNT:policy/lambda-my-function-policy
```

### Paso 4: Aplicar Límites de Permisos

Implemente límites de permisos para establecer los permisos máximos de los roles de ejecución de Lambda.

```bash
# Create a permission boundary that caps Lambda role capabilities
cat > lambda-permission-boundary.json << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowedServices",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject", "s3:PutObject", "s3:ListBucket",
        "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "dynamodb:UpdateItem",
        "sqs:SendMessage", "sqs:ReceiveMessage", "sqs:DeleteMessage",
        "sns:Publish",
        "secretsmanager:GetSecretValue",
        "kms:Decrypt", "kms:GenerateDataKey",
        "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
        "xray:PutTraceSegments", "xray:PutTelemetryRecords"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyPrivilegeEscalation",
      "Effect": "Deny",
      "Action": [
        "iam:CreateUser", "iam:CreateRole", "iam:CreatePolicy",
        "iam:AttachRolePolicy", "iam:AttachUserPolicy",
        "iam:PutRolePolicy", "iam:PutUserPolicy",
        "iam:CreateAccessKey", "iam:PassRole",
        "lambda:CreateFunction", "lambda:UpdateFunctionConfiguration",
        "sts:AssumeRole"
      ],
      "Resource": "*"
    }
  ]
}
EOF

# Create and apply the boundary
aws iam create-policy \
  --policy-name lambda-permission-boundary \
  --policy-document file://lambda-permission-boundary.json

aws iam put-role-permissions-boundary \
  --role-name lambda-my-function-role \
  --permissions-boundary arn:aws:iam::ACCOUNT:policy/lambda-permission-boundary
```

### Paso 5: Validar Políticas con IAM Access Analyzer

Utilice Access Analyzer para validar las políticas conforme a las mejores prácticas de seguridad.

```bash
# Validate the scoped policy
aws accessanalyzer validate-policy \
  --policy-document file://lambda-scoped-policy.json \
  --policy-type IDENTITY_POLICY \
  --query 'findings[*].[findingType,issueCode,learnMoreLink]' --output table

# Check for unused access
aws accessanalyzer check-no-new-access \
  --new-policy-document file://lambda-scoped-policy.json \
  --existing-policy-document file://old-broad-policy.json \
  --policy-type IDENTITY_POLICY

# Verify the permission boundary effectiveness
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::ACCOUNT:role/lambda-my-function-role \
  --action-names iam:CreateUser iam:PassRole s3:GetObject dynamodb:PutItem \
  --query 'EvaluationResults[*].[EvalActionName,EvalDecision]' --output table
```

### Paso 6: Imponer Estándares de Roles con SCP

Aplique Políticas de Control de Servicios (SCP) para evitar que las funciones Lambda utilicen roles excesivamente amplios.

```bash
# SCP to deny Lambda functions using AdministratorAccess
cat > scp-deny-lambda-admin.json << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyLambdaAdminRole",
    "Effect": "Deny",
    "Action": "lambda:CreateFunction",
    "Resource": "*",
    "Condition": {
      "ForAnyValue:StringLike": {
        "lambda:FunctionArn": "*"
      },
      "ArnLike": {
        "iam:PassedToService": "lambda.amazonaws.com"
      }
    }
  },
  {
    "Sid": "RequirePermissionBoundary",
    "Effect": "Deny",
    "Action": [
      "iam:CreateRole",
      "iam:AttachRolePolicy",
      "iam:PutRolePolicy"
    ],
    "Resource": "arn:aws:iam::*:role/lambda-*",
    "Condition": {
      "StringNotEquals": {
        "iam:PermissionsBoundary": "arn:aws:iam::*:policy/lambda-permission-boundary"
      }
    }
  }]
}
EOF

aws organizations create-policy \
  --name "lambda-role-guardrails" \
  --type SERVICE_CONTROL_POLICY \
  --content file://scp-deny-lambda-admin.json
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Rol de Ejecución | Rol de IAM asumido por Lambda durante la ejecución de la función que define todas las acciones de la API de AWS que puede realizar |
| Privilegio Mínimo | Principio de seguridad que consiste en otorgar únicamente los permisos mínimos necesarios para que una función realice sus operaciones previstas |
| Límite de Permisos | Política de IAM que establece los permisos máximos que puede tener un rol de ejecución, incluso si las políticas de identidad otorgan acceso más amplio |
| IAM Access Analyzer | Servicio de AWS que genera políticas de privilegio mínimo basadas en el uso real de CloudTrail y valida políticas en busca de problemas de seguridad |
| Política Delimitada por Recursos | Política de IAM que especifica ARN de recursos exactos en lugar de comodines, limitando el acceso solo a los recursos específicos necesarios |
| Prevención de Confused Deputy | Adición de condiciones `aws:SourceAccount` o `aws:SourceArn` a políticas de confianza para prevenir ataques de asunción de rol entre cuentas |

## Herramientas y Sistemas

- **IAM Access Analyzer**: Genera políticas de privilegio mínimo a partir de datos de CloudTrail y valida la seguridad de las políticas
- **IAM Policy Simulator**: Prueba los permisos efectivos de un rol frente a acciones de API específicas antes del despliegue
- **CloudTrail**: Registro de auditoría de todas las llamadas a API utilizado para determinar el uso real de permisos de la función
- **Prowler**: Herramienta de seguridad con verificaciones específicas de Lambda para permisos y configuración de roles
- **Checkov**: Escáner de infraestructura como código que valida políticas IAM de Lambda en CloudFormation/Terraform

## Escenarios Comunes

### Escenario: Reducción de una Función Lambda de AdministratorAccess a Privilegio Mínimo

**Contexto**: Una auditoría de seguridad encuentra 12 funciones Lambda que utilizan un rol de ejecución compartido con `AdministratorAccess`. El equipo necesita restringir cada función a los permisos mínimos requeridos sin interrumpir la producción.

**Enfoque**:
1. Habilitar eventos de datos de CloudTrail para Lambda para capturar el uso real de API por función
2. Esperar 30 días para recopilar una muestra representativa de llamadas a API
3. Usar la generación de políticas de IAM Access Analyzer para el uso de rol de cada función
4. Crear políticas individuales delimitadas para cada función basadas en el uso real de API
5. Aplicar límites de permisos para establecer el tope máximo de permisos
6. Desplegar roles delimitados en staging y ejecutar pruebas de integración
7. Implementar en producción con despliegue canario y plan de reversión
8. Validar con IAM Policy Simulator antes de eliminar el rol amplio antiguo

**Errores Comunes**: Algunas funciones Lambda pueden tener rutas de código poco frecuentes que solo se activan mensualmente (trabajos por lotes, manejadores de errores). Una ventana de observación de 30 días puede omitir llamadas a API raras. Revise el código de la función junto con los datos de CloudTrail para identificar todas las posibles llamadas a API. Utilice la validación de políticas de Access Analyzer en lugar de depender únicamente de las políticas generadas.

## Formato de Salida

```
Lambda Execution Role Security Report
========================================
Account: 123456789012
Review Date: 2026-02-23
Functions Audited: 34

ROLE PERMISSION SUMMARY:
  Functions with AdministratorAccess:    3 (CRITICAL)
  Functions with PowerUserAccess:        5 (HIGH)
  Functions with wildcard actions:      12 (MEDIUM)
  Functions with scoped policies:       14 (OK)

REMEDIATION PROGRESS:
  [x] payment-processor: Scoped to DynamoDB + S3 + KMS (3 actions)
  [x] order-notification: Scoped to SNS + SES (2 actions)
  [ ] data-pipeline: Generating policy from 30-day CloudTrail data
  [ ] image-resizer: Awaiting staging validation

PERMISSION BOUNDARY STATUS:
  Functions with boundary applied:  14 / 34
  Functions without boundary:       20 / 34

POLICY VALIDATION RESULTS:
  Policies with security warnings:   4
  Policies with errors:              0
  Policies with suggestions:        12
```
