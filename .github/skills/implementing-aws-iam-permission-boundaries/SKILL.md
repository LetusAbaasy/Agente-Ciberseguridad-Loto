---
name: implementing-aws-iam-permission-boundaries
description: Configura límites de permisos (permission boundaries) de AWS IAM que establecen
  los permisos máximos que una política basada en identidad puede otorgar a un usuario o rol,
  de modo que los permisos efectivos sean la intersección entre la política de identidad y el
  límite, incluso si la política otorga AdministratorAccess. Úsalo cuando los equipos de
  seguridad deleguen la creación de roles y políticas IAM a desarrolladores en autoservicio
  mientras aplican techos de privilegio mínimo y previenen la escalada de privilegios.
domain: cybersecurity
subdomain: identity-access-management
tags:
- aws
- iam
- permission-boundaries
- least-privilege
- delegation
- cloud-security
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078
- T1110
- T1556
- T1098
- T1078.004
---

# Implementación de Límites de Permisos en AWS IAM

## Descripción General

Los límites de permisos (permission boundaries) de IAM son una función avanzada de AWS que establece los permisos máximos que una política basada en identidad puede otorgar a una entidad IAM (usuario o rol). Permiten a los equipos de seguridad centralizados delegar de forma segura la creación de roles y políticas IAM a los desarrolladores de aplicaciones sin riesgo de escalada de privilegios. Los permisos efectivos de una entidad son la intersección de sus políticas basadas en identidad y su límite de permisos: incluso si una política de identidad otorga `AdministratorAccess`, el límite de permisos la restringe únicamente a las acciones permitidas.


## Cuándo Usar

- Al desplegar o configurar capacidades de límites de permisos de AWS IAM en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Prerrequisitos

- Cuenta de AWS con acceso administrativo a IAM
- Comprensión del lenguaje de políticas de AWS IAM (JSON)
- AWS CLI v2 configurado con las credenciales apropiadas
- Terraform o CloudFormation para despliegue de infraestructura como código

## Conceptos Clave

### Cómo Funcionan los Límites de Permisos

```
Identity-Based Policy          Permission Boundary
(What the role CAN do)    ∩    (What the role MAY do)
        │                              │
        └──────────┬───────────────────┘
                   │
          Effective Permissions
    (Only actions in BOTH policies)
```

### Lógica de Evaluación de Políticas

AWS evalúa los permisos en este orden:
1. **Denegación explícita (Explicit Deny)** en cualquier política - siempre prevalece
2. **Organizations SCP** - establece el máximo para toda la organización
3. **Permission Boundary** - establece el máximo a nivel de entidad
4. **Identity-Based Policy** - otorga los permisos reales
5. **Resource-Based Policy** - acceso entre cuentas (evaluado por separado)

La entidad solo puede realizar una acción si TODOS los tipos de políticas aplicables la permiten.

### Casos de Uso Clave

| Caso de Uso | Descripción |
|-------------|-------------|
| Delegación a desarrolladores | Permite que los desarrolladores creen roles IAM sin escalar más allá de su límite |
| Aislamiento de sandbox | Limita lo que los roles pueden hacer en cuentas de sandbox/desarrollo |
| Cargas de trabajo multi-tenant | Asegura que los roles específicos de un tenant no puedan acceder a recursos de otros tenants |
| Roles de pipeline CI/CD | Restringe los roles de automatización a servicios específicos |

## Flujo de Trabajo

### Paso 1: Definir la Política de Límite de Permisos

Crea una política administrada que defina los permisos máximos permitidos:

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowedServices",
            "Effect": "Allow",
            "Action": [
                "s3:*",
                "dynamodb:*",
                "lambda:*",
                "logs:*",
                "cloudwatch:*",
                "sqs:*",
                "sns:*",
                "events:*",
                "states:*",
                "xray:*",
                "ec2:Describe*",
                "ec2:CreateTags",
                "sts:AssumeRole",
                "kms:Decrypt",
                "kms:GenerateDataKey",
                "kms:DescribeKey",
                "secretsmanager:GetSecretValue"
            ],
            "Resource": "*"
        },
        {
            "Sid": "AllowIAMPassRole",
            "Effect": "Allow",
            "Action": "iam:PassRole",
            "Resource": "arn:aws:iam::*:role/app-*",
            "Condition": {
                "StringEquals": {
                    "iam:PassedToService": [
                        "lambda.amazonaws.com",
                        "states.amazonaws.com"
                    ]
                }
            }
        },
        {
            "Sid": "DenyBoundaryDeletion",
            "Effect": "Deny",
            "Action": [
                "iam:DeletePolicy",
                "iam:DeletePolicyVersion",
                "iam:CreatePolicyVersion"
            ],
            "Resource": "arn:aws:iam::*:policy/DeveloperBoundary"
        },
        {
            "Sid": "DenyBoundaryRemoval",
            "Effect": "Deny",
            "Action": [
                "iam:DeleteUserPermissionsBoundary",
                "iam:DeleteRolePermissionsBoundary"
            ],
            "Resource": "*"
        }
    ]
}
```

### Paso 2: Crear la Política de Delegación para Desarrolladores

Otorga a los desarrolladores la capacidad de crear roles IAM, pero únicamente con el límite adjunto:

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowCreateRoleWithBoundary",
            "Effect": "Allow",
            "Action": [
                "iam:CreateRole",
                "iam:AttachRolePolicy",
                "iam:DetachRolePolicy",
                "iam:PutRolePolicy",
                "iam:DeleteRolePolicy"
            ],
            "Resource": "arn:aws:iam::*:role/app-*",
            "Condition": {
                "StringEquals": {
                    "iam:PermissionsBoundary": "arn:aws:iam::*:policy/DeveloperBoundary"
                }
            }
        },
        {
            "Sid": "AllowCreatePolicyScoped",
            "Effect": "Allow",
            "Action": [
                "iam:CreatePolicy",
                "iam:DeletePolicy",
                "iam:CreatePolicyVersion",
                "iam:DeletePolicyVersion"
            ],
            "Resource": "arn:aws:iam::*:policy/app-*"
        },
        {
            "Sid": "AllowViewIAM",
            "Effect": "Allow",
            "Action": [
                "iam:Get*",
                "iam:List*"
            ],
            "Resource": "*"
        }
    ]
}
```

### Paso 3: Adjuntar el Límite

```bash
# Create the boundary policy
aws iam create-policy \
    --policy-name DeveloperBoundary \
    --policy-document file://developer-boundary.json

# Attach boundary to an existing role
aws iam put-role-permissions-boundary \
    --role-name developer-role \
    --permissions-boundary arn:aws:iam::123456789012:policy/DeveloperBoundary

# Create a new role with boundary
aws iam create-role \
    --role-name app-lambda-executor \
    --assume-role-policy-document file://trust-policy.json \
    --permissions-boundary arn:aws:iam::123456789012:policy/DeveloperBoundary
```

### Paso 4: Prevenir la Escalada de Privilegios

El límite debe incluir declaraciones deny para impedir que los desarrolladores:
- Eliminen el límite de sus propios roles
- Modifiquen la propia política de límite
- Creen roles sin el límite adjunto
- Accedan a servicios IAM para escalar privilegios

### Paso 5: Desplegar con Terraform

```hcl
resource "aws_iam_policy" "developer_boundary" {
  name   = "DeveloperBoundary"
  path   = "/"
  policy = file("${path.module}/policies/developer-boundary.json")
}

resource "aws_iam_role" "app_role" {
  name                 = "app-lambda-executor"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = aws_iam_policy.developer_boundary.arn
}
```

## Lista de Verificación de Validación

- [ ] Política de límite de permisos creada y revisada por el equipo de seguridad
- [ ] El límite incluye declaraciones deny que impiden su automodificación
- [ ] La política de delegación para desarrolladores exige el límite en todos los roles nuevos
- [ ] Convención de nombres de roles aplicada (p. ej., prefijo `app-*`)
- [ ] Se probó la creación de roles por desarrolladores con y sin límite (debe fallar sin límite)
- [ ] Rutas de escalada de privilegios probadas y bloqueadas
- [ ] Registro de CloudTrail habilitado para llamadas a la API de IAM
- [ ] Política de límite versionada en control de código fuente
- [ ] Pruebas automatizadas validan la eficacia del límite
- [ ] Documentación proporcionada a los equipos de desarrollo

## Referencias

- [Documentación de Límites de Permisos de AWS IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [Cuándo y Dónde Usar Límites de Permisos - AWS Security Blog](https://aws.amazon.com/blogs/security/when-and-where-to-use-iam-permissions-boundaries/)
- [Ejemplo de Límite de Permisos en AWS - GitHub](https://github.com/aws-samples/example-permissions-boundary)
- [AWS Prescriptive Guidance - Creación de Límites de Permisos](https://docs.aws.amazon.com/prescriptive-guidance/latest/transitioning-to-multiple-aws-accounts/creating-a-permissions-boundary.html)
