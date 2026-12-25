---
name: revision-de-seguridad-funciones-serverless
description: 'Revisión de seguridad de funciones serverless en AWS Lambda, Azure Functions y GCP Cloud Functions para identificar roles de ejecución excesivamente permisivos, variables de entorno inseguras, vulnerabilidades de inyección y protecciones de tiempo de ejecución faltantes.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-en-la-nube
- serverless
- lambda
- azure-functions
- cloud-functions
- revision-de-seguridad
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
- T1055
---

# Revisión de Seguridad de Funciones Serverless

## Cuándo Usar

- Al auditar aplicaciones serverless antes del despliegue en producción
- Al investigar una posible exposición de datos a través de variables de entorno o registros de funciones
- Al evaluar el radio de impacto de un rol de ejecución de función serverless comprometido
- Cuando las revisiones de cumplimiento requieren documentación de controles de seguridad serverless
- Al construir plantillas seguras por defecto para despliegues serverless

**No usar** para evaluaciones de seguridad de contenedores o máquinas virtuales (use herramientas de escaneo de contenedores), para pruebas de seguridad de API (use herramientas DAST en la capa de API Gateway), ni para detección de amenazas serverless en tiempo real (use AWS Lambda Extensions con agentes de seguridad).

## Requisitos Previos

- AWS CLI, Azure CLI y gcloud CLI configurados con los permisos apropiados
- Acceso de lectura a configuraciones de funciones, políticas y roles de ejecución
- Prowler o Checkov para escaneo automatizado de seguridad serverless
- SAM CLI o Serverless Framework para análisis local de funciones
- CloudTrail, Azure Monitor o Cloud Audit Logs habilitados para monitoreo de invocaciones de funciones

## Flujo de Trabajo

### Paso 1: Enumerar Todas las Funciones Serverless y Configuraciones

Liste todas las funciones en los proveedores en la nube con su entorno de ejecución, memoria, tiempo de espera y configuración de red.

```bash
# AWS Lambda: List all functions with key security attributes
aws lambda list-functions \
  --query 'Functions[*].[FunctionName,Runtime,MemorySize,Timeout,Role,VpcConfig.VpcId,Layers[*].Arn]' \
  --output table

# Check for functions using deprecated runtimes
aws lambda list-functions \
  --query 'Functions[?Runtime==`python3.7` || Runtime==`nodejs14.x` || Runtime==`dotnetcore3.1`].[FunctionName,Runtime]' \
  --output table

# Azure Functions: List all function apps
az functionapp list \
  --query "[].{Name:name, Runtime:siteConfig.linuxFxVersion, ResourceGroup:resourceGroup, HttpsOnly:httpsOnly}" \
  -o table

# GCP Cloud Functions: List all functions
gcloud functions list \
  --format="table(name, runtime, status, httpsTrigger.url, serviceAccountEmail, vpcConnector)"
```

### Paso 2: Auditar Permisos del Rol de Ejecución

Revise los roles IAM adjuntos a las funciones en busca de políticas excesivamente permisivas.

```bash
# AWS: Check each Lambda function's execution role
for func in $(aws lambda list-functions --query 'Functions[*].FunctionName' --output text); do
  role_arn=$(aws lambda get-function-configuration --function-name "$func" --query 'Role' --output text)
  role_name=$(echo "$role_arn" | awk -F'/' '{print $NF}')
  echo "=== $func -> $role_name ==="

  # List attached policies
  aws iam list-attached-role-policies --role-name "$role_name" \
    --query 'AttachedPolicies[*].[PolicyName,PolicyArn]' --output table

  # Check for wildcard actions
  for policy_arn in $(aws iam list-attached-role-policies --role-name "$role_name" --query 'AttachedPolicies[*].PolicyArn' --output text); do
    version=$(aws iam get-policy --policy-arn "$policy_arn" --query 'Policy.DefaultVersionId' --output text)
    aws iam get-policy-version --policy-arn "$policy_arn" --version-id "$version" \
      --query 'PolicyVersion.Document' --output json | python3 -c "
import json, sys
doc = json.load(sys.stdin)
for stmt in doc.get('Statement', []):
    actions = stmt.get('Action', [])
    if isinstance(actions, str): actions = [actions]
    resources = stmt.get('Resource', [])
    if isinstance(resources, str): resources = [resources]
    if '*' in actions or any(a.endswith(':*') for a in actions):
        print(f'  WARNING: {stmt[\"Effect\"]} {actions} on {resources}')
" 2>/dev/null
  done
done
```

### Paso 3: Verificar Variables de Entorno en Busca de Secretos

Escanee las variables de entorno de las funciones en busca de credenciales codificadas, claves API y cadenas de conexión a bases de datos.

```bash
# AWS Lambda: Extract environment variables
for func in $(aws lambda list-functions --query 'Functions[*].FunctionName' --output text); do
  envvars=$(aws lambda get-function-configuration --function-name "$func" \
    --query 'Environment.Variables' --output json 2>/dev/null)
  if [ "$envvars" != "null" ] && [ -n "$envvars" ]; then
    echo "=== $func ==="
    echo "$envvars" | python3 -c "
import json, sys, re
vars = json.load(sys.stdin)
sensitive_patterns = [
    r'(?i)(password|secret|key|token|credential|api.?key)',
    r'(?i)(aws.?access|aws.?secret)',
    r'(?i)(database.?url|connection.?string|db.?pass)',
    r'AKIA[0-9A-Z]{16}'
]
for key, value in vars.items():
    for pattern in sensitive_patterns:
        if re.search(pattern, key) or re.search(pattern, str(value)):
            masked = value[:4] + '****' + value[-4:] if len(value) > 8 else '****'
            print(f'  SENSITIVE: {key} = {masked}')
            break
"
  fi
done

# Azure Functions: Check app settings
for app in $(az functionapp list --query "[].name" -o tsv); do
  rg=$(az functionapp show --name "$app" --query "resourceGroup" -o tsv)
  echo "=== $app ==="
  az functionapp config appsettings list \
    --name "$app" --resource-group "$rg" \
    --query "[?contains(name,'KEY') || contains(name,'SECRET') || contains(name,'PASSWORD')].{Name:name}" \
    -o table 2>/dev/null
done
```

### Paso 4: Revisar Disparadores de Funciones y Controles de Acceso

Verifique que los disparadores de funciones cuenten con la autenticación y autorización apropiadas.

```bash
# AWS: Check for unauthenticated Lambda function URLs
aws lambda list-function-url-configs \
  --function-name FUNCTION_NAME \
  --query 'FunctionUrlConfigs[*].[FunctionUrl,AuthType,Cors]' --output table

# Check for resource-based policies allowing public invocation
for func in $(aws lambda list-functions --query 'Functions[*].FunctionName' --output text); do
  policy=$(aws lambda get-policy --function-name "$func" --query 'Policy' --output text 2>/dev/null)
  if [ -n "$policy" ]; then
    echo "$policy" | python3 -c "
import json, sys
doc = json.loads(sys.stdin.read())
for stmt in doc.get('Statement', []):
    principal = stmt.get('Principal', {})
    if principal == '*' or principal == {'AWS': '*'}:
        print(f'WARNING: $func has public invoke policy: {stmt.get(\"Sid\", \"unnamed\")}')" 2>/dev/null
  fi
done

# GCP: Check for unauthenticated Cloud Functions
gcloud functions list --format=json | python3 -c "
import json, sys
functions = json.load(sys.stdin)
for func in functions:
    name = func.get('name', '').split('/')[-1]
    trigger = func.get('httpsTrigger', {})
    if trigger and func.get('ingressSettings') == 'ALLOW_ALL':
        print(f'WARNING: {name} allows all ingress traffic')
"
```

### Paso 5: Analizar el Código de la Función en Busca de Vulnerabilidades de Seguridad

Revise el código de la función para detectar problemas comunes de seguridad serverless.

```bash
# Download Lambda function code for review
aws lambda get-function --function-name FUNCTION_NAME \
  --query 'Code.Location' --output text | xargs curl -o function.zip
unzip function.zip -d function-code/

# Scan with Bandit (Python) or ESLint security plugin (Node.js)
# Python functions
pip install bandit
bandit -r function-code/ -f json -o bandit-results.json

# Node.js functions
npm install -g eslint @microsoft/eslint-plugin-sdl
eslint --ext .js function-code/

# Check for common serverless vulnerabilities:
# 1. SQL injection in database queries
# 2. Command injection via os.system or subprocess
# 3. Insecure deserialization
# 4. Event data injection (untrusted event parameters)
# 5. Excessive function permissions
grep -rn "os.system\|subprocess\|eval(\|exec(" function-code/ || echo "No obvious injection patterns"
grep -rn "pickle.loads\|yaml.load\b" function-code/ || echo "No deserialization risks"
```

### Paso 6: Ejecutar Escaneo Automatizado de Seguridad Serverless

Ejecute Checkov y Prowler para comprobaciones automatizadas de cumplimiento en recursos serverless.

```bash
# Checkov scan for serverless frameworks
checkov -d ./serverless-project/ \
  --framework serverless \
  --output json > checkov-serverless.json

# Prowler Lambda-specific checks
prowler aws \
  --checks lambda_function_no_secrets_in_variables \
           lambda_function_url_auth_type \
           lambda_function_using_supported_runtimes \
           lambda_function_not_publicly_accessible \
  -M json-ocsf \
  -o ./prowler-lambda/
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Rol de Ejecución | Rol IAM asumido por una función serverless durante su ejecución que define a qué recursos de AWS/nube puede acceder la función |
| Inyección de Eventos | Ataque específico de serverless donde datos no confiables en la carga útil del disparador de eventos se usan de manera insegura en la lógica de la función |
| Function URL | Endpoint HTTP(S) directo para invocar funciones Lambda sin API Gateway, que puede quedar configurado sin autenticación |
| Arranque en Frío (Cold Start) | Ejecución inicial de la función que incluye el aprovisionamiento del contenedor, durante el cual los agentes y extensiones de seguridad deben inicializarse |
| Política Basada en Recursos | Política adjunta a la propia función que define quién puede invocarla, independiente del rol de ejecución |
| Integración con Secrets Manager | Patrón para recuperar configuración sensible desde un servicio de gestión de secretos en lugar de almacenarla en variables de entorno |

## Herramientas y Sistemas

- **AWS Lambda**: Plataforma principal de cómputo serverless con roles de ejecución, capas y políticas de recursos
- **Checkov**: Herramienta de análisis estático para infraestructura como código con políticas de seguridad específicas para serverless
- **Prowler**: Herramienta de seguridad en la nube con comprobaciones específicas para Lambda sobre permisos, acceso público y versiones de entorno de ejecución
- **Bandit**: Herramienta de análisis estático de Python para detectar problemas de seguridad en el código fuente de funciones
- **OWASP Serverless Top 10**: Marco de riesgos de seguridad específico para arquitecturas serverless

## Escenarios Comunes

### Escenario: Función Lambda con Rol de Administrador Filtrando Secretos por Variables de Entorno

**Contexto**: Una revisión de seguridad descubre una función Lambda con el rol de ejecución `AdministratorAccess` y credenciales de base de datos almacenadas en texto plano en variables de entorno visibles en los registros de CloudWatch.

**Enfoque**:
1. Enumere el rol de ejecución de la función y descubra la política administrada `AdministratorAccess`
2. Revise las variables de entorno y encuentre `DB_PASSWORD`, `API_KEY` y `STRIPE_SECRET_KEY` en texto plano
3. Revise los registros de CloudWatch y encuentre credenciales impresas en sentencias de depuración
4. Cree una política IAM con alcance limitado que otorgue solo las acciones específicas necesarias de DynamoDB y S3
5. Migre los secretos a AWS Secrets Manager y actualice la función para recuperarlos en tiempo de ejecución
6. Elimine el registro de depuración que imprime datos sensibles
7. Rote todas las credenciales expuestas y habilite el cifrado de la función Lambda con KMS

**Errores Comunes**: Cambiar el rol de ejecución de una función puede romperla si el nuevo rol es demasiado restrictivo. Pruebe primero en un entorno de staging. Los cambios en variables de entorno generan una nueva versión de la función, así que asegúrese de actualizar los alias y disparadores. Las llamadas a Secrets Manager añaden latencia; almacene en caché los secretos dentro del contexto de ejecución para evitar consultas en cada invocación.

## Formato de Salida

```
Serverless Function Security Review
=======================================
Account: 123456789012
Functions Reviewed: 34
Review Date: 2026-02-23

CRITICAL FINDINGS:
[SRVL-001] Overly Permissive Execution Role
  Function: payment-processor
  Role: AdministratorAccess (full AWS access)
  Required Permissions: DynamoDB:PutItem, S3:GetObject (2 actions)
  Remediation: Create scoped policy with only required permissions

[SRVL-002] Secrets in Environment Variables
  Function: payment-processor
  Variables: DB_PASSWORD, STRIPE_SECRET_KEY, API_KEY
  Risk: Visible in console, API, and CloudWatch logs
  Remediation: Migrate to Secrets Manager, remove from env vars

SUMMARY:
  Functions with admin roles:           3 / 34
  Functions with secrets in env vars:   8 / 34
  Functions with deprecated runtimes:   5 / 34
  Functions with public access:         2 / 34
  Functions without VPC:               28 / 34
  Functions with wildcard permissions: 12 / 34
```
