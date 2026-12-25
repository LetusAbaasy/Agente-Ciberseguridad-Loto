---
name: implementacion-de-zero-standing-privilege-con-cyberark
description: Despliega CyberArk Secure Cloud Access (SCA) para eliminar privilegios permanentes en AWS, Azure y GCP aprovisionando roles efímeros y acotados bajo un esquema justo a tiempo regido por el marco TEA (Tiempo, Permisos y Aprobaciones). Úsese al diseñar o implementar modelos de zero standing privilege o acceso privilegiado justo a tiempo con CyberArk, o al reemplazar roles persistentes de administrador en la nube por sesiones limitadas en el tiempo y sujetas a aprobación.
domain: cybersecurity
subdomain: identity-access-management
tags:
- cyberark
- zero-standing-privilege
- acceso-justo-a-tiempo
- pam
- seguridad-en-la-nube
- minimo-privilegio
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


# Implementación de Zero Standing Privilege con CyberArk

## Descripción general

Zero Standing Privileges (ZSP) es un modelo de seguridad en el que ningún usuario ni identidad conserva acceso privilegiado persistente. En su lugar, el acceso elevado se aprovisiona dinámicamente bajo un modelo justo a tiempo (JIT) y se revoca automáticamente tras su uso. CyberArk implementa ZSP mediante su módulo Secure Cloud Access (SCA), que crea roles efímeros y acotados en entornos en la nube (AWS, Azure, GCP) que existen únicamente durante la sesión. El marco TEA — Tiempo, Permisos (Entitlements) y Aprobaciones — rige cada sesión de acceso privilegiado.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de zero standing privilege con CyberArk en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- CyberArk Identity Security Platform (Privilege Cloud o autohospedado)
- Licencia de CyberArk Secure Cloud Access (SCA)
- Cuentas de proveedores en la nube (AWS, Azure, GCP) con acceso de administrador para la integración
- Integración ITSM (ServiceNow, Jira) para flujos de aprobación
- CyberArk Vault configurado con gestión de cajas fuertes (safes)

## Conceptos centrales

### Marco TEA (Tiempo, Permisos y Aprobaciones)

| Componente | Descripción | Configuración |
|-----------|-------------|---------------|
| **Tiempo** | Duración de la sesión privilegiada | Mín. 15 minutos, máx. 8 horas, predeterminado 1 hora |
| **Permisos (Entitlements)** | Permisos otorgados durante la sesión | Roles/políticas IAM acotados dinámicamente |
| **Aprobaciones** | Flujo de autorización previo al acceso | Aprobación automática, por gerente o multinivel |

### Arquitectura ZSP

```
User requests access via CyberArk
        │
        ├── CyberArk evaluates request against policies:
        │   ├── Is user eligible for this access?
        │   ├── Does the request comply with TEA policies?
        │   └── Is approval required?
        │
        ├── [If approval needed] → Route to approver (ITSM/ChatOps)
        │
        ├── Upon approval:
        │   ├── CyberArk creates ephemeral IAM role in target cloud
        │   ├── Scopes permissions to minimum required entitlements
        │   ├── Sets session TTL (time-bound)
        │   └── Provisions temporary credentials
        │
        ├── User accesses cloud resources via session
        │   ├── All actions logged and recorded
        │   └── Session monitored for policy violations
        │
        └── Session expires:
            ├── Ephemeral role deleted
            ├── Temporary credentials revoked
            └── Zero standing privileges remain
```

### Componentes de CyberArk

| Componente | Rol |
|-----------|------|
| Identity Security Platform | Gestión central y motor de políticas |
| Privilege Cloud Vault | Almacena credenciales y claves privilegiadas |
| Secure Cloud Access | Crea y destruye roles efímeros en la nube |
| Endpoint Privilege Manager | Controla privilegios de administrador local y elevación de aplicaciones |
| Privileged Session Manager | Graba y monitorea sesiones privilegiadas |

## Flujo de trabajo

### Paso 1: Integrar Proveedores en la Nube

**Integración con AWS:**
1. Crea un rol de integración de CyberArk en AWS IAM
2. Configura una política de confianza entre cuentas que permita a CyberArk asumir roles
3. Crea políticas IAM que definan los permisos máximos permitidos
4. Registra las cuentas de AWS en CyberArk SCA

```json
{
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {
            "AWS": "arn:aws:iam::CYBERARK_ACCOUNT:role/CyberArkSCARole"
        },
        "Action": "sts:AssumeRole",
        "Condition": {
            "StringEquals": {
                "sts:ExternalId": "cyberark-external-id"
            }
        }
    }]
}
```

**Integración con Azure:**
1. Registra CyberArk como aplicación empresarial en Microsoft Entra ID
2. Otorga a CyberArk permisos de aplicación: `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`
3. Crea roles personalizados de Azure con permisos acotados
4. Registra las suscripciones de Azure en CyberArk SCA

**Integración con GCP:**
1. Crea una cuenta de servicio para CyberArk en GCP
2. Otorga los roles IAM Admin y Service Account Admin
3. Configura Workload Identity Federation para acceso entre nubes
4. Registra los proyectos de GCP en CyberArk SCA

### Paso 2: Definir Políticas de Acceso

Crea políticas que mapeen funciones laborales a permisos en la nube:

```yaml
# CyberArk SCA Policy Example
policy_name: "developer-aws-read-access"
description: "Read-only access to AWS production for developers"
target_cloud: "aws"
target_accounts: ["123456789012", "987654321098"]

time_policy:
  max_duration: "4h"
  default_duration: "1h"
  business_hours_only: true
  timezone: "America/New_York"

entitlement_policy:
  aws_managed_policies:
    - "arn:aws:iam::aws:policy/ReadOnlyAccess"
  deny_actions:
    - "iam:*"
    - "organizations:*"
    - "sts:*"
  resource_restrictions:
    - "arn:aws:s3:::production-*"

approval_policy:
  approval_required: true
  approvers:
    - type: "manager"
    - type: "group"
      group: "cloud-security-team"
  auto_approve_conditions:
    - previous_approved_same_policy: true
      within_days: 7
  escalation_timeout: "2h"
  escalation_approver: "cloud-security-lead"
```

### Paso 3: Configurar el Monitoreo de Sesiones

Configura la grabación y el monitoreo en tiempo real de sesiones privilegiadas:

1. Habilita la grabación de sesiones para todas las sesiones ZSP
2. Configura el registro de pulsaciones de teclas para sesiones SSH/RDP
3. Configura alertas en tiempo real para actividades sospechosas:
   - Intentos de escalada de privilegios durante la sesión
   - Acceso a recursos fuera del alcance de la política
   - Duración de sesión superior a 2 veces el patrón normal
4. Envía los metadatos de sesión al SIEM

### Paso 4: Implementar Flujos de Aprobación

Integra con herramientas ITSM para solicitudes y aprobaciones de acceso:

- **ServiceNow**: El conector CyberArk SCA crea tickets de ServiceNow para aprobación
- **Slack/Teams**: Bot de ChatOps para aprobaciones rápidas en plataformas de mensajería
- **Jira**: Integración para solicitudes de acceso relacionadas con desarrollo
- **Aprobación Automática**: Configura reglas para solicitudes repetidas y de bajo riesgo previamente aprobadas

### Paso 5: Migrar desde Privilegios Permanentes

```
Phase 1: DISCOVERY (Weeks 1-2)
    ├── Inventory all standing privileged roles across cloud accounts
    ├── Map users to their standing role assignments
    ├── Analyze CloudTrail/activity logs for actual permission usage
    └── Identify roles that can be converted to JIT

Phase 2: POLICY CREATION (Weeks 3-4)
    ├── Create ZSP policies based on actual usage analysis
    ├── Define TEA parameters for each policy
    ├── Configure approval workflows
    └── Test policies with pilot users

Phase 3: MIGRATION (Weeks 5-8)
    ├── Assign ZSP policies to pilot group
    ├── Remove standing privileges from pilot users
    ├── Monitor for access issues and adjust policies
    ├── Expand to additional teams incrementally
    └── Remove all standing privileges organization-wide

Phase 4: GOVERNANCE (Ongoing)
    ├── Monthly review of ZSP policy effectiveness
    ├── Quarterly entitlement optimization
    ├── Monitor for policy drift or standing privilege re-creation
    └── Report ZSP metrics to security leadership
```

## Lista de Verificación de Validación

- [ ] Proveedores en la nube integrados con CyberArk SCA
- [ ] Políticas TEA definidas para todos los escenarios de acceso privilegiado
- [ ] Flujos de aprobación configurados y probados
- [ ] Grabación y monitoreo de sesiones habilitados
- [ ] Todos los roles privilegiados permanentes identificados para migración
- [ ] Grupo piloto operando correctamente con ZSP sin privilegios permanentes
- [ ] Procedimiento de emergencia (break-glass) definido para acceso crítico
- [ ] Integración con SIEM recibiendo registros de sesiones y accesos
- [ ] Reglas de aprobación automática configuradas para accesos repetidos de bajo riesgo
- [ ] Plan de migración organizacional aprobado y programado
- [ ] Seguimiento de KPIs: reducción en asignaciones de privilegios permanentes

## Referencias

- [CyberArk Zero Standing Privileges](https://www.cyberark.com/what-is/zero-standing-privileges/)
- [CyberArk ZSP Implementation with AWS](https://aws.amazon.com/blogs/apn/how-to-implement-zero-standing-privileges-with-cyberark-for-securing-access-to-the-aws-console/)
- [CyberArk Blueprint - Zero Standing Privilege](https://docs.cyberark.com/cyberark-blueprint/latest/en/content/zero-standing-privilege.htm)
- [Documentación de CyberArk Secure Cloud Access](https://docs.cyberark.com/ispss-access/latest/en/content/getstarted/acc-frst-page.htm)
