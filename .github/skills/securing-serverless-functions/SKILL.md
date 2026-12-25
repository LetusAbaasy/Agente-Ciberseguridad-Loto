---
name: aseguramiento-de-funciones-serverless
description: 'Refuerza plataformas de cómputo serverless (AWS Lambda, Azure Functions, Google
  Cloud Functions): roles IAM de privilegio mínimo, escaneo de vulnerabilidades en dependencias,
  integración de gestión de secretos, validación de entrada, autenticación de URL de función y
  monitoreo en tiempo de ejecución. Úsese al desplegar funciones serverless con acceso confidencial,
  auditar roles excesivamente permisivos o agregar funciones a un pipeline DevSecOps.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-serverless
- aws-lambda
- azure-functions
- endurecimiento-de-funciones
- cadena-de-suministro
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

# Aseguramiento de Funciones Serverless

## Cuándo Usar

- Al desplegar funciones Lambda o Azure Functions con acceso a datos confidenciales o API en la nube
- Al auditar cargas de trabajo serverless existentes en busca de roles IAM excesivamente permisivos
- Al integrar funciones serverless en un pipeline DevSecOps con escaneo de seguridad automatizado
- Cuando se descubren secretos codificados o dependencias vulnerables en el código de la función
- Al establecer monitoreo en tiempo de ejecución para cargas de trabajo serverless con el fin de detectar inyecciones o robo de credenciales

**No usar** para seguridad de cómputo basada en contenedores (consulte `securing-kubernetes-on-cloud`), configuración de API Gateway (consulte `implementing-cloud-waf-rules`) o decisiones de diseño de arquitectura serverless.

## Requisitos Previos

- AWS Lambda, Azure Functions o GCP Cloud Functions con acceso de despliegue
- Pipeline CI/CD con herramientas de escaneo de dependencias (`npm audit`, Snyk, Dependabot)
- AWS Secrets Manager, Azure Key Vault o HashiCorp Vault para gestión de secretos
- CloudWatch, Application Insights o Cloud Logging para monitoreo de funciones

## Flujo de Trabajo

### Paso 1: Aplicar Roles IAM de Privilegio Mínimo

Asigne a cada función Lambda un rol IAM dedicado con permisos limitados únicamente a los recursos específicos a los que accede. Nunca comparta roles IAM entre funciones.

```bash
# Create a least-privilege role for a specific Lambda function
aws iam create-role \
  --role-name order-processor-lambda-role \
  --assume-role-policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {"Service": "lambda.amazonaws.com"},
      "Action": "sts:AssumeRole"
    }]
  }'

# Attach a scoped policy (not AmazonDynamoDBFullAccess)
aws iam put-role-policy \
  --role-name order-processor-lambda-role \
  --policy-name order-processor-policy \
  --policy-document '{
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
        "Resource": "arn:aws:dynamodb:us-east-1:123456789012:table/Orders"
      },
      {
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/order-processor:*"
      },
      {
        "Effect": "Allow",
        "Action": ["secretsmanager:GetSecretValue"],
        "Resource": "arn:aws:secretsmanager:us-east-1:123456789012:secret:order-api-key-*"
      }
    ]
  }'
```

### Paso 2: Eliminar Secretos Codificados

Reemplace las credenciales en texto plano en variables de entorno por referencias a servicios de gestión de secretos. Utilice extensiones de Lambda o llamadas al SDK para recuperar secretos en tiempo de ejecución.

```python
# INSECURE: Hardcoded credentials in environment variable
# DB_PASSWORD = os.environ['DB_PASSWORD']  # Stored as plaintext in Lambda config

# SECURE: Retrieve from AWS Secrets Manager with caching
import boto3
from botocore.exceptions import ClientError
import json

_secret_cache = {}

def get_secret(secret_name):
    if secret_name in _secret_cache:
        return _secret_cache[secret_name]

    client = boto3.client('secretsmanager')
    response = client.get_secret_value(SecretId=secret_name)
    secret = json.loads(response['SecretString'])
    _secret_cache[secret_name] = secret
    return secret

def lambda_handler(event, context):
    db_creds = get_secret('production/database/credentials')
    db_host = db_creds['host']
    db_password = db_creds['password']
    # Use credentials securely
```

```bash
# Enable encryption at rest for Lambda environment variables
aws lambda update-function-configuration \
  --function-name order-processor \
  --kms-key-arn arn:aws:kms:us-east-1:123456789012:key/key-id
```

### Paso 3: Escanear Dependencias en Busca de Vulnerabilidades

Integre el escaneo automatizado de dependencias en el pipeline CI/CD para detectar paquetes vulnerables antes del despliegue.

```bash
# npm audit for Node.js Lambda functions
cd lambda-function/
npm audit --audit-level=high
npm audit fix

# Snyk scanning in CI/CD pipeline
snyk test --severity-threshold=high
snyk monitor --project-name=order-processor-lambda

# pip-audit for Python Lambda functions
pip-audit -r requirements.txt --desc on --fix

# Scan Lambda deployment package with Trivy
trivy fs --severity HIGH,CRITICAL ./lambda-package/
```

```yaml
# GitHub Actions CI/CD security scanning
name: Lambda Security Scan
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install dependencies
        run: npm ci
      - name: Run npm audit
        run: npm audit --audit-level=high
      - name: Snyk vulnerability scan
        uses: snyk/actions/node@master
        env:
          SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
      - name: Scan with Semgrep for code vulnerabilities
        uses: returntocorp/semgrep-action@v1
        with:
          config: p/owasp-top-ten
```

### Paso 4: Implementar Validación de Entrada

Valide y sanee todos los datos de entrada de eventos para prevenir ataques de inyección, incluidos inyección SQL, inyección de comandos e inyección NoSQL a través de fuentes de eventos de Lambda.

```python
import re
import json
from jsonschema import validate, ValidationError

# Define expected input schema
ORDER_SCHEMA = {
    "type": "object",
    "properties": {
        "orderId": {"type": "string", "pattern": "^[a-zA-Z0-9-]{1,36}$"},
        "customerId": {"type": "string", "pattern": "^[a-zA-Z0-9]{1,20}$"},
        "amount": {"type": "number", "minimum": 0.01, "maximum": 999999.99},
        "currency": {"type": "string", "enum": ["USD", "EUR", "GBP"]}
    },
    "required": ["orderId", "customerId", "amount", "currency"],
    "additionalProperties": False
}

def lambda_handler(event, context):
    # Validate API Gateway event body
    try:
        body = json.loads(event.get('body', '{}'))
        validate(instance=body, schema=ORDER_SCHEMA)
    except (json.JSONDecodeError, ValidationError) as e:
        return {
            'statusCode': 400,
            'body': json.dumps({'error': 'Invalid input', 'details': str(e)})
        }

    # Safe to proceed with validated input
    order_id = body['orderId']
    # Use parameterized queries for database operations
```

### Paso 5: Configurar Autenticación de URL de Función y API Gateway

Asegure los endpoints de invocación de funciones con la autenticación adecuada. Nunca exponga URL de funciones Lambda sin autenticación IAM o Cognito.

```bash
# Secure Lambda function URL with IAM auth (not NONE)
aws lambda create-function-url-config \
  --function-name order-processor \
  --auth-type AWS_IAM \
  --cors '{
    "AllowOrigins": ["https://app.company.com"],
    "AllowMethods": ["POST"],
    "AllowHeaders": ["Content-Type", "Authorization"],
    "MaxAge": 3600
  }'

# API Gateway with Cognito authorizer
aws apigateway create-authorizer \
  --rest-api-id abc123 \
  --name CognitoAuth \
  --type COGNITO_USER_POOLS \
  --provider-arns "arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_EXAMPLE"
```

### Paso 6: Habilitar Monitoreo y Registro en Tiempo de Ejecución

Configure GuardDuty Lambda Network Activity Monitoring y el registro estructurado de CloudWatch para detectar comportamientos anómalos de las funciones.

```bash
# Enable GuardDuty Lambda protection
aws guardduty update-detector \
  --detector-id <detector-id> \
  --features '[{"Name": "LAMBDA_NETWORK_ACTIVITY_LOGS", "Status": "ENABLED"}]'

# Configure Lambda to use structured logging
aws lambda update-function-configuration \
  --function-name order-processor \
  --logging-config '{"LogFormat": "JSON", "ApplicationLogLevel": "INFO", "SystemLogLevel": "WARN"}'
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Cold Start | Invocación inicial de la función que incluye el aprovisionamiento del contenedor, aumentando la latencia y creando una ventana donde los secretos en caché pueden no estar disponibles |
| Inyección de Eventos | Ataque en el que se incrusta entrada maliciosa en datos de eventos de Lambda provenientes de API Gateway, S3, SQS u otras fuentes de eventos para explotar la función |
| Rol de Ejecución | Rol IAM asumido por Lambda durante la ejecución, que define todos los permisos de API en la nube que la función puede usar |
| URL de Función | Endpoint HTTPS directo para funciones Lambda que puede configurarse con autenticación IAM o sin autenticación (`NONE` es inseguro) |
| Layer | Paquete de despliegue de Lambda que contiene código o dependencias compartidas que deben escanearse en busca de vulnerabilidades de forma independiente |
| Concurrencia Reservada | Número máximo de ejecuciones concurrentes para una función, útil para prevenir ataques de agotamiento de recursos |
| Concurrencia Aprovisionada | Instancias de función preinicializadas que reducen la latencia de cold start y aseguran que los secretos estén en caché |

## Herramientas y Sistemas

- **AWS Lambda Power Tuning**: Herramienta de código abierto para optimizar la configuración de memoria y tiempo de espera de Lambda equilibrando seguridad y rendimiento
- **Snyk**: Herramienta SCA que escanea dependencias de Lambda en busca de vulnerabilidades conocidas con sugerencias de corrección automática
- **Semgrep**: Herramienta SAST con reglas específicas para serverless que detectan vulnerabilidades de inyección, secretos codificados y configuraciones inseguras
- **GuardDuty Lambda Protection**: Servicio de AWS que monitorea la actividad de red de Lambda en busca de conexiones a endpoints maliciosos
- **AWS X-Ray**: Servicio de rastreo distribuido para detectar conexiones externas sospechosas y anomalías de latencia en invocaciones de Lambda

## Escenarios Comunes

### Escenario: Inyección SQL vía API Gateway a Lambda y RDS

**Contexto**: Una función Lambda recibe entrada de usuario desde API Gateway y construye consultas SQL mediante concatenación de cadenas contra una base de datos RDS PostgreSQL. Un atacante inyecta payloads SQL a través de la API.

**Enfoque**:
1. Auditar el código de la función Lambda en busca de concatenación de cadenas en consultas SQL
2. Reemplazar todas las consultas formateadas con cadenas por consultas parametrizadas utilizando el controlador de base de datos
3. Implementar validación de entrada usando JSON Schema antes de cualquier operación de base de datos
4. Agregar una regla WAF en API Gateway para bloquear patrones comunes de inyección SQL
5. Desplegar Semgrep en el pipeline CI/CD con el conjunto de reglas `python.django.security.injection.sql`
6. Habilitar GuardDuty Lambda Protection para detectar patrones anómalos de conexión a la base de datos

**Errores Comunes**: Confiar únicamente en reglas WAF sin corregir la vulnerabilidad subyacente del código permite a los atacantes eludirla con trucos de codificación. Usar incorrectamente métodos ORM (consultas sin procesar) aún permite inyecciones.

## Formato de Salida

```
Serverless Security Assessment Report
=======================================
Account: 123456789012
Functions Assessed: 47
Assessment Date: 2025-02-23

CRITICAL FINDINGS:
  [SLS-001] order-processor: SQL injection via string concatenation
    Language: Python 3.12 | Runtime: Lambda
    Vulnerable Code: f"SELECT * FROM orders WHERE id = '{order_id}'"
    Remediation: Use parameterized queries with psycopg2

  [SLS-002] payment-handler: Hardcoded Stripe API key in environment variable
    Key: sk_live_XXXX... (unencrypted)
    Remediation: Migrate to AWS Secrets Manager with KMS encryption

HIGH FINDINGS:
  [SLS-003] 12 functions share the same IAM execution role with s3:*
  [SLS-004] 8 functions have function URLs with AuthType: NONE
  [SLS-005] 23 functions have dependencies with known HIGH CVEs

DEPENDENCY VULNERABILITIES:
  axios@0.21.1:         CVE-2023-45857 (HIGH) - 5 functions affected
  jsonwebtoken@8.5.1:   CVE-2022-23529 (CRITICAL) - 3 functions affected
  lodash@4.17.15:       CVE-2021-23337 (HIGH) - 11 functions affected

SUMMARY:
  Critical: 2 | High: 5 | Medium: 12 | Low: 8
  Functions with Least Privilege: 14/47 (30%)
  Functions with Secrets Manager: 19/47 (40%)
  Functions with Input Validation: 22/47 (47%)
```
