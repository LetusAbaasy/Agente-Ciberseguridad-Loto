---
name: aseguramiento-de-permisos-de-aws-iam
description: 'Refuerza las configuraciones de AWS IAM para imponer el acceso de privilegio mínimo, cubriendo
  el alcance de políticas IAM, límites de permisos, integración con IAM Access Analyzer y estrategias de rotación
  de credenciales. Úsese al reducir el radio de explosión de identidades de AWS comprometidas,
  auditar políticas IAM excesivamente permisivas o configurar límites de permisos y
  revisión de hallazgos de Access Analyzer entre cuentas en la nube.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- aws-iam
- privilegio-minimo
- limites-de-permisos
- access-analyzer
- identidad-en-la-nube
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
mitre_f3:
  tactics:
  - initial-access
  - positioning
  techniques:
  - id: F1006.001
    name: 'Account Takeover: Exposed API Key'
    tactic: initial-access
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
  - id: T1550.001
    name: 'Use Alternate Authentication Material: Application Access Token'
    tactic: initial-access
    source: attack
  - id: T1110.003
    name: 'Brute Force: Password Spraying'
    tactic: initial-access
    source: attack
  - id: F1005.004
    name: 'Account Manipulation: Change Account Details'
    tactic: positioning
    source: f3
---

# Aseguramiento de Permisos de AWS IAM

## Cuándo Usar

- Al incorporar nuevas cuentas de AWS o cargas de trabajo que requieran políticas IAM delimitadas
- Cuando IAM Access Analyzer reporta políticas excesivamente permisivas o permisos no utilizados
- Al prepararse para una auditoría de cumplimiento que exija evidencia de privilegio mínimo (SOC 2, PCI-DSS)
- Al migrar de claves de acceso de larga duración a credenciales temporales basadas en roles
- Al remediar hallazgos de AWS Security Hub relacionados con configuraciones incorrectas de IAM

**No usar** para configuraciones de Azure AD o Google Cloud IAM, lógica de autorización a nivel de aplicación ni configuración de proveedores de identidad federados (consulte `managing-cloud-identity-with-okta`).

## Requisitos Previos

- Cuenta de AWS con acceso administrativo o permisos `IAM:FullAccess`
- AWS CLI v2 instalado y configurado con perfiles con nombre
- AWS CloudTrail habilitado durante al menos 90 días de historial de actividad de API
- Familiaridad con la sintaxis de políticas IAM basada en JSON y la notación de recursos ARN

## Flujo de Trabajo

### Paso 1: Inventariar Entidades y Políticas de IAM Existentes

Genere un inventario exhaustivo de todos los usuarios, roles, grupos y políticas adjuntas de IAM utilizando la CLI de AWS y los informes de credenciales de IAM. Identifique cuentas con acceso a la consola, claves de acceso programático y sus marcas de tiempo de último uso.

```bash
# Generate IAM credential report
aws iam generate-credential-report
aws iam get-credential-report --query 'Content' --output text | base64 -d > iam-report.csv

# List all IAM roles and their attached policies
aws iam list-roles --query 'Roles[*].[RoleName,Arn,CreateDate]' --output table

# Find users with access keys older than 90 days
aws iam list-users --query 'Users[*].UserName' --output text | while read user; do
  aws iam list-access-keys --user-name "$user" \
    --query "AccessKeyMetadata[?CreateDate<='$(date -d '-90 days' +%Y-%m-%d)'].[UserName,AccessKeyId,Status,CreateDate]" \
    --output table
done
```

### Paso 2: Habilitar y Analizar Hallazgos de IAM Access Analyzer

Active IAM Access Analyzer a nivel de organización o cuenta para identificar recursos compartidos externamente y generar recomendaciones de políticas de privilegio mínimo basadas en la actividad de CloudTrail.

```bash
# Create an Access Analyzer for the account
aws accessanalyzer create-analyzer \
  --analyzer-name account-analyzer \
  --type ACCOUNT

# List active findings for external access
aws accessanalyzer list-findings \
  --analyzer-arn arn:aws:access-analyzer:us-east-1:123456789012:analyzer/account-analyzer \
  --filter '{"status": {"eq": ["ACTIVE"]}}'

# Generate a policy based on CloudTrail activity for a specific role
aws accessanalyzer start-policy-generation \
  --policy-generation-details '{
    "principalArn": "arn:aws:iam::123456789012:role/AppRole",
    "cloudTrailDetails": {
      "trailArn": "arn:aws:cloudtrail:us-east-1:123456789012:trail/management-trail",
      "startTime": "2025-01-01T00:00:00Z",
      "endTime": "2025-03-01T00:00:00Z"
    }
  }'
```

### Paso 3: Delimitar Políticas a Recursos y Condiciones Específicos

Reemplace los ARN de recursos con comodines por identificadores de recursos específicos. Agregue condiciones de política de IAM para el cumplimiento de MFA, restricciones de IP de origen y ventanas de acceso basadas en tiempo.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowS3ReadSpecificBucket",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::production-data-bucket",
        "arn:aws:s3:::production-data-bucket/*"
      ],
      "Condition": {
        "Bool": {"aws:MultiFactorAuthPresent": "true"},
        "IpAddress": {"aws:SourceIp": "10.0.0.0/8"},
        "DateGreaterThan": {"aws:CurrentTime": "2025-01-01T00:00:00Z"}
      }
    }
  ]
}
```

### Paso 4: Implementar Límites de Permisos

Adjunte límites de permisos a roles y usuarios de IAM para definir el alcance máximo de permisos que una entidad puede recibir, evitando la escalada de privilegios incluso si un administrador adjunta una política excesivamente permisiva.

```bash
# Create a permission boundary policy
aws iam create-policy \
  --policy-name DeveloperPermissionBoundary \
  --policy-document file://developer-boundary.json

# Attach the boundary to an IAM role
aws iam put-role-permissions-boundary \
  --role-name DeveloperRole \
  --permissions-boundary "arn:aws:iam::123456789012:policy/DeveloperPermissionBoundary"
```

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowCommonServices",
      "Effect": "Allow",
      "Action": [
        "s3:*",
        "dynamodb:*",
        "lambda:*",
        "logs:*",
        "cloudwatch:*"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyIAMChanges",
      "Effect": "Deny",
      "Action": [
        "iam:CreateUser",
        "iam:DeleteUser",
        "iam:CreateRole",
        "iam:DeleteRole",
        "iam:AttachRolePolicy",
        "iam:PutRolePermissionsBoundary"
      ],
      "Resource": "*"
    }
  ]
}
```

### Paso 5: Imponer MFA y Eliminar Credenciales de Larga Duración

Exija MFA para todos los usuarios humanos que accedan a la consola y CLI de AWS. Migre las cargas de trabajo de claves de acceso de usuario IAM a roles IAM con credenciales temporales mediante STS `AssumeRole`.

```bash
# Enforce MFA via SCP at the organization level
aws organizations create-policy \
  --name RequireMFA \
  --type SERVICE_CONTROL_POLICY \
  --content '{
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "DenyAllExceptMFA",
        "Effect": "Deny",
        "NotAction": [
          "iam:CreateVirtualMFADevice",
          "iam:EnableMFADevice",
          "iam:ListMFADevices",
          "iam:ResyncMFADevice",
          "sts:GetSessionToken"
        ],
        "Resource": "*",
        "Condition": {
          "BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}
        }
      }
    ]
  }'

# Deactivate unused access keys
aws iam update-access-key --user-name old-user --access-key-id AKIAEXAMPLE --status Inactive
```

### Paso 6: Automatizar el Monitoreo Continuo de IAM

Despliegue reglas de AWS Config y controles de Security Hub para evaluar continuamente la postura de IAM. Configure reglas de EventBridge para alertar sobre cambios de alto riesgo en IAM, como la creación de nuevas claves de acceso raíz o modificaciones de políticas.

```bash
# Enable AWS Config rule for IAM password policy
aws configservice put-config-rule \
  --config-rule '{
    "ConfigRuleName": "iam-password-policy",
    "Source": {
      "Owner": "AWS",
      "SourceIdentifier": "IAM_PASSWORD_POLICY"
    },
    "InputParameters": "{\"RequireUppercaseCharacters\":\"true\",\"RequireLowercaseCharacters\":\"true\",\"RequireSymbols\":\"true\",\"RequireNumbers\":\"true\",\"MinimumPasswordLength\":\"14\",\"MaxPasswordAge\":\"90\"}"
  }'

# EventBridge rule to detect root account usage
aws events put-rule \
  --name DetectRootUsage \
  --event-pattern '{
    "detail-type": ["AWS API Call via CloudTrail"],
    "detail": {
      "userIdentity": {"type": ["Root"]}
    }
  }'
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Privilegio Mínimo | Otorgar únicamente los permisos mínimos necesarios para que una identidad realice su función |
| Límite de Permisos | Función avanzada de IAM que establece los permisos máximos que puede tener una entidad, independientemente de las políticas adjuntas |
| IAM Access Analyzer | Servicio de AWS que utiliza razonamiento automatizado para identificar recursos compartidos externamente y generar políticas de privilegio mínimo a partir de la actividad de CloudTrail |
| Política de Control de Servicios (SCP) | Política a nivel de organización que establece límites de permisos en todas las cuentas de una organización de AWS |
| Assume Role | Operación de STS que devuelve credenciales de seguridad temporales para acceso entre cuentas o entre servicios |
| Informe de Credenciales | CSV generado por AWS que enumera todos los usuarios de IAM, sus claves de acceso, estado de MFA y marcas de tiempo de última actividad |
| Condición de Política | Restricciones en políticas IAM que limitan cuándo y cómo se aplican los permisos, como requisitos de MFA o rangos de IP |
| Federación de Identidades | Permitir que proveedores de identidad externos otorguen acceso temporal a AWS sin crear usuarios de IAM |

## Herramientas y Sistemas

- **AWS IAM Access Analyzer**: Genera políticas de privilegio mínimo a partir de la actividad de CloudTrail e identifica recursos compartidos con entidades externas
- **AWS Config**: Evalúa continuamente el cumplimiento de la configuración de IAM frente a reglas administradas y personalizadas
- **AWS Security Hub**: Agrega hallazgos de seguridad de IAM desde Access Analyzer, Config y herramientas de terceros en un panel unificado
- **IAM Policy Simulator**: Prueba los efectos de las políticas de IAM antes del despliegue simulando llamadas a API frente a la lógica de evaluación de políticas
- **Prowler**: Herramienta de evaluación de seguridad de AWS de código abierto que ejecuta más de 300 verificaciones, incluidas mejores prácticas de IAM y controles CIS benchmark

## Escenarios Comunes

### Escenario: Rol de Desarrollador Sobreaprovisionado con AdministratorAccess

**Contexto**: Una startup adjuntó la política administrada por AWS `AdministratorAccess` a todos los roles de desarrollador por rapidez durante el desarrollo inicial. Una auditoría de seguridad revela 15 roles con acceso completo a la cuenta, mientras que los desarrolladores solo usan S3, Lambda y DynamoDB.

**Enfoque**:
1. Habilitar IAM Access Analyzer y generar recomendaciones de políticas basadas en 90 días de datos de CloudTrail para cada rol
2. Crear políticas delimitadas que permitan únicamente los buckets S3, funciones Lambda y tablas DynamoDB específicos a los que accede cada equipo
3. Adjuntar un límite de permisos que deniegue acciones de IAM, Organizations y facturación
4. Desplegar las nuevas políticas en un rol paralelo con monitoreo de CloudTrail antes de reemplazar el original
5. Eliminar `AdministratorAccess` y rotar todas las claves de acceso

**Errores Comunes**: Reemplazar políticas sin un período de prueba paralelo provoca interrupciones del servicio. Olvidar delimitar `Lambda:InvokeFunction` a ARN de funciones específicos deja abiertas rutas de movimiento lateral.

### Escenario: Rotación de Claves de Acceso Comprometidas entre Múltiples Servicios

**Contexto**: Se encuentra una clave de acceso en un repositorio público de GitHub. La clave pertenece a un usuario de IAM con permisos de S3 y EC2 en tres cuentas de AWS.

**Enfoque**:
1. Desactivar de inmediato la clave comprometida mediante `aws iam update-access-key --status Inactive`
2. Revisar los registros de CloudTrail para todas las llamadas a API realizadas con la clave comprometida en los últimos 30 días
3. Crear una nueva clave de acceso para el usuario y actualizar todos los servicios dependientes y pipelines CI/CD
4. Eliminar la clave comprometida después de confirmar que todos los servicios utilizan las nuevas credenciales
5. Migrar la carga de trabajo para usar roles de IAM con credenciales temporales de STS y prevenir futuras exposiciones de claves

**Errores Comunes**: Eliminar la clave antes de desactivarla impide el análisis forense de qué servicios dependían de ella. No verificar las tres cuentas en busca de actividad no autorizada deja posibles puertas traseras sin detectar.

## Formato de Salida

```
IAM Security Assessment Report
==============================
Account ID: 123456789012
Assessment Date: 2025-02-23
Analyzer: IAM Access Analyzer + Prowler v4.3

CRITICAL FINDINGS:
[C-001] Root account has active access keys
  - Resource: arn:aws:iam::123456789012:root
  - Remediation: Delete root access keys, enable MFA on root
  - CIS Benchmark: 1.4 (Ensure no root account access key exists)

[C-002] IAM user 'deploy-bot' has AdministratorAccess with no MFA
  - Resource: arn:aws:iam::123456789012:user/deploy-bot
  - Last Activity: 2025-02-20
  - Remediation: Replace with IAM role, enforce MFA condition

HIGH FINDINGS:
[H-001] 3 IAM policies use wildcard Resource "*" with sensitive actions
  - Policies: DevPolicy, CIPolicy, LegacyAdminPolicy
  - Remediation: Scope resources to specific ARNs using Access Analyzer

[H-002] 7 access keys older than 90 days detected
  - Users: svc-backup, svc-monitoring, dev-alice, dev-bob, ...
  - Remediation: Rotate keys, migrate to role-based access

SUMMARY:
  Total Findings: 14
  Critical: 2 | High: 4 | Medium: 5 | Low: 3
  Compliance Score: 62% (CIS AWS Foundations Benchmark v3.0)
```
