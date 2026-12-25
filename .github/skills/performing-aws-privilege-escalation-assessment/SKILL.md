---
name: evaluacion-de-escalada-de-privilegios-en-aws
description: Realice evaluaciones autorizadas de escalada de privilegios en entornos AWS para identificar configuraciones erróneas de IAM que permitan a usuarios o roles elevar sus permisos utilizando Pacu, CloudFox, Principal Mapper y técnicas manuales de análisis de políticas IAM.
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-en-la-nube
- aws
- escalada-de-privilegios
- iam
- pacu
- seguridad-ofensiva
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

# Evaluación de escalada de privilegios en AWS

## Cuándo utilizarlo

- Al realizar pruebas de penetración autorizadas en configuraciones de AWS IAM.
- Al validar que las políticas de IAM sigan el principio de mínimo privilegio.
- Al evaluar el radio de impacto de una credencial de AWS comprometida.
- Al elaborar revisiones de seguridad para cambios en roles y políticas de IAM en canalizaciones CI/CD.
- Al evaluar relaciones de confianza entre cuentas en busca de riesgos de escalada de privilegios.

**No utilizar** para pruebas no autorizadas contra cuentas de AWS, para evaluar vectores de ataque que no sean IAM (SSRF, vulnerabilidades de aplicaciones) o como sustituto de una prueba integral de penetración en la nube. Obtenga siempre autorización escrita antes de realizar pruebas.

## Requisitos previos

- Autorización escrita para pruebas de escalada de privilegios en la cuenta de AWS objetivo.
- Usuario o rol de IAM de prueba con permisos limitados como punto de partida.
- Pacu instalado (`pip install pacu`).
- CloudFox instalado (`go install github.com/BishopFox/cloudfox@latest`).
- PMapper (Principal Mapper) instalado (`pip install principalmapper`).
- AWS CLI configurado con credenciales de prueba y registro de CloudTrail habilitado para trazabilidad de auditoría.

## Flujo de trabajo

### Paso 1: Enumerar los permisos iniciales

Establezca la línea base de permisos del principal de prueba antes de intentar la escalada.

```bash
# Get current identity
aws sts get-caller-identity

# Enumerate inline and attached policies for the current user
aws iam list-user-policies --user-name test-user
aws iam list-attached-user-policies --user-name test-user

# Get group memberships and group policies
aws iam list-groups-for-user --user-name test-user
for group in $(aws iam list-groups-for-user --user-name test-user --query 'Groups[*].GroupName' --output text); do
  echo "=== Group: $group ==="
  aws iam list-group-policies --group-name "$group"
  aws iam list-attached-group-policies --group-name "$group"
done

# Simulate specific API calls to map effective permissions
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::ACCOUNT:user/test-user \
  --action-names iam:CreateUser iam:AttachUserPolicy iam:PassRole \
    lambda:CreateFunction ec2:RunInstances sts:AssumeRole \
  --query 'EvaluationResults[*].[EvalActionName,EvalDecision]' --output table
```

### Paso 2: Escanear rutas de escalada de privilegios con Pacu

Utilice el escáner de escalada de privilegios de Pacu para identificar técnicas conocidas de escalada en IAM.

```bash
# Start Pacu session
pacu

# Create session and set credentials
Pacu (new:session) > set_keys --key-alias privesc-test

# Enumerate IAM configuration
Pacu > run iam__enum_users_roles_policies_groups
Pacu > run iam__enum_permissions

# Run privilege escalation scanner
Pacu > run iam__privesc_scan

# The scanner checks for 21+ known escalation methods including:
# - iam:CreatePolicyVersion (create admin policy version)
# - iam:SetDefaultPolicyVersion (revert to permissive older version)
# - iam:AttachUserPolicy / iam:AttachRolePolicy (attach admin policy)
# - iam:PutUserPolicy / iam:PutRolePolicy (create inline admin policy)
# - iam:PassRole + lambda:CreateFunction (Lambda with admin role)
# - iam:PassRole + ec2:RunInstances (EC2 with admin instance profile)
# - iam:CreateLoginProfile / iam:UpdateLoginProfile (set console password)
# - iam:CreateAccessKey (create keys for other users)
# - sts:AssumeRole (assume more privileged roles)
# - glue:CreateDevEndpoint + iam:PassRole (Glue with admin role)
```

### Paso 3: Mapear grafos de escalada de privilegios con PMapper

Utilice Principal Mapper para construir un grafo de todos los principales de IAM e identificar aristas de escalada.

```bash
# Collect IAM data for graph construction
pmapper graph create --account ACCOUNT_ID

# Query for paths to admin
pmapper query 'who can do iam:AttachUserPolicy with * on *'
pmapper query 'who can do sts:AssumeRole with arn:aws:iam::ACCOUNT:role/AdminRole'

# Find all principals that can escalate to admin
pmapper analysis

# Visualize the privilege escalation graph
pmapper visualize --filetype png

# Check specific escalation paths
pmapper query 'can arn:aws:iam::ACCOUNT:user/test-user do iam:CreatePolicyVersion with *'
pmapper query 'can arn:aws:iam::ACCOUNT:user/test-user do sts:AssumeRole with arn:aws:iam::ACCOUNT:role/*'
```

### Paso 4: Probar la asunción de roles entre cuentas

Evalúe políticas de confianza entre cuentas en busca de asunciones de rol mal configuradas que permitan escaladas no autorizadas.

```bash
# List all roles and their trust policies
aws iam list-roles --query 'Roles[*].[RoleName,Arn]' --output text | while read name arn; do
  trust=$(aws iam get-role --role-name "$name" --query 'Role.AssumeRolePolicyDocument' --output json 2>/dev/null)
  # Check for wildcards or broad trust
  echo "$trust" | python3 -c "
import json, sys
doc = json.load(sys.stdin)
for stmt in doc.get('Statement', []):
    principal = stmt.get('Principal', {})
    condition = stmt.get('Condition', {})
    if isinstance(principal, dict):
        aws_princ = principal.get('AWS', '')
    else:
        aws_princ = principal
    if '*' in str(aws_princ) or 'root' in str(aws_princ):
        has_external_id = 'sts:ExternalId' in str(condition)
        has_mfa = 'aws:MultiFactorAuthPresent' in str(condition)
        print(f'ROLE: $name')
        print(f'  Principal: {aws_princ}')
        print(f'  ExternalId required: {has_external_id}')
        print(f'  MFA required: {has_mfa}')
        if not has_external_id and not has_mfa:
            print(f'  WARNING: No ExternalId or MFA condition - confused deputy risk')
" 2>/dev/null
done

# Test role assumption
aws sts assume-role \
  --role-arn arn:aws:iam::TARGET_ACCOUNT:role/CrossAccountRole \
  --role-session-name privesc-test \
  --duration-seconds 900
```

### Paso 5: Enumerar rutas de ataque con CloudFox

Utilice CloudFox para identificar superficies de ataque adicionales, incluyendo políticas basadas en recursos y rutas de escalada específicas del servicio.

```bash
# Run all CloudFox checks
cloudfox aws --profile target-account all-checks -o ./cloudfox-output/

# Specific privilege escalation checks
cloudfox aws --profile target-account permissions
cloudfox aws --profile target-account role-trusts
cloudfox aws --profile target-account access-keys
cloudfox aws --profile target-account env-vars  # Lambda environment variables with secrets
cloudfox aws --profile target-account instances  # EC2 with instance profiles
cloudfox aws --profile target-account endpoints  # Exposed services
```

### Paso 6: Documentar hallazgos y remediación

Compile todas las rutas de escalada descubiertas con pasos de prueba de concepto y recomendaciones de remediación.

```bash
# Generate a consolidated report
cat > privesc-report.md << 'EOF'
# AWS Privilege Escalation Assessment Report

## Tested Escalation Vectors

| Vector | Status | Starting Principal | Escalated To | Risk |
|--------|--------|--------------------|--------------|------|
| iam:CreatePolicyVersion | EXPLOITABLE | test-user | AdministratorAccess | Critical |
| iam:PassRole + lambda:CreateFunction | EXPLOITABLE | dev-role | LambdaAdminRole | Critical |
| sts:AssumeRole (cross-account) | EXPLOITABLE | test-user | ProdAdminRole | High |
| iam:AttachUserPolicy | BLOCKED | test-user | N/A | N/A |
| ec2:RunInstances + iam:PassRole | BLOCKED | test-user | N/A | N/A |

## Remediation
1. Apply permission boundaries to all IAM users and roles
2. Remove iam:CreatePolicyVersion from non-admin principals
3. Add sts:ExternalId condition to all cross-account role trust policies
4. Implement SCP guardrails preventing privilege escalation actions
EOF
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| Escalada de privilegios en IAM | Explotación de políticas IAM excesivamente permisivas para obtener un acceso superior al otorgado originalmente a un principal. |
| Límite de permisos (Permission Boundary) | Política de IAM que establece los permisos máximos que puede tener un principal, independientemente de las políticas basadas en identidad adjuntas. |
| `iam:PassRole` | Acción de IAM que permite a un principal pasar un rol de IAM a un servicio de AWS, habilitando al servicio a actuar con los permisos de ese rol. |
| Confused Deputy | Ataque en el que un atacante engaña a un servicio de confianza para ejecutar acciones en su nombre mediante la asunción de roles entre cuentas sin validación de `ExternalId`. |
| Política de control de servicio (SCP) | Política de AWS Organizations que establece los permisos máximos para las cuentas miembro, brindando barreras contra la escalada de privilegios. |
| Principal Mapper | Herramienta de código abierto que modela los principales de IAM y sus rutas de escalada como un grafo dirigido para su análisis. |

## Herramientas y sistemas

- **Pacu**: framework de explotación de AWS con más de 21 módulos de escalada de privilegios para detección y explotación automatizadas.
- **Principal Mapper**: herramienta de análisis de IAM basada en grafos que mapea rutas de escalada entre principales.
- **CloudFox**: herramienta de enumeración de AWS enfocada en identificar rutas de ataque desde la perspectiva de un atacante.
- **IAM Policy Simulator**: herramienta nativa de AWS para probar permisos efectivos contra acciones API específicas.
- **AWS Access Analyzer**: servicio que identifica políticas de recursos que otorgan acceso externo y valida cambios en políticas de IAM.

## Escenarios comunes

### Escenario: Rol de desarrollador con iam:CreatePolicyVersion deriva en acceso de administrador

**Contexto**: durante una evaluación autorizada, un evaluador descubre que un rol de desarrollador tiene el permiso `iam:CreatePolicyVersion`, lo que permite crear una nueva versión de cualquier política administrada por el cliente con permisos arbitrarios.

**Enfoque**:
1. Enumere las políticas adjuntas al rol de desarrollador mediante `iam__enum_permissions` en Pacu.
2. Identifique que el rol puede llamar a `iam:CreatePolicyVersion` sobre su propia política adjunta.
3. Cree una nueva versión de la política con `"Action": "*", "Resource": "*", "Effect": "Allow"`.
4. Establezca la nueva versión como la versión predeterminada de la política.
5. Verifique el acceso de administrador llamando a `iam:ListUsers`, `s3:ListBuckets`, etc.
6. Documente la cadena de escalada y recomiende eliminar `iam:CreatePolicyVersion` e implementar límites de permisos.

**Errores comunes**: AWS limita las políticas administradas a 5 versiones. Si existen las 5, debe eliminar una versión antes de crear una nueva. Registre siempre la versión predeterminada original para restaurarla durante la limpieza. Los límites de permisos impiden esta escalada si están configurados correctamente, por lo que verifique las políticas de límite antes de declarar un hallazgo.

## Formato de salida

```
AWS Privilege Escalation Assessment Report
=============================================
Account: 123456789012 (Production)
Assessment Date: 2026-02-23
Starting Principal: arn:aws:iam::123456789012:user/test-user
Starting Permissions: S3 read-only, Lambda invoke, EC2 describe
Authorization: Signed by CISO, engagement #PT-2026-014

ESCALATION PATHS DISCOVERED: 4

[PRIVESC-001] iam:CreatePolicyVersion -> Admin
  Severity: CRITICAL
  Starting Permission: iam:CreatePolicyVersion on policy/dev-policy
  Escalation: Created policy version 6 with Action:* Resource:*
  Time to Exploit: < 2 minutes
  Remediation: Remove iam:CreatePolicyVersion, apply permission boundary

[PRIVESC-002] iam:PassRole + lambda:CreateFunction -> LambdaAdminRole
  Severity: CRITICAL
  Starting Permission: iam:PassRole, lambda:CreateFunction
  Escalation: Created Lambda function with AdminRole, invoked to get admin credentials
  Time to Exploit: < 5 minutes
  Remediation: Restrict iam:PassRole to specific role ARNs with condition key

[PRIVESC-003] sts:AssumeRole -> Cross-Account Admin
  Severity: HIGH
  Starting Permission: sts:AssumeRole on arn:aws:iam::987654321098:role/SharedRole
  Escalation: Role trust policy allows any principal in source account
  Remediation: Add sts:ExternalId condition and restrict Principal to specific roles

TOTAL ESCALATION PATHS: 4 (2 Critical, 1 High, 1 Medium)
PERMISSION BOUNDARIES IN PLACE: 0 / 47 IAM principals
SCP GUARDRAILS BLOCKING ESCALATION: 0 / 3 tested vectors
```
