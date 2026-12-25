---
name: implementing-azure-ad-privileged-identity-management
description: Configura Microsoft Entra Privileged Identity Management (PIM) para convertir
  asignaciones privilegiadas permanentes en roles elegibles de duración limitada que
  requieren justificación, MFA y aprobación, cubriendo roles de Entra, roles de recursos
  de Azure y PIM para Grupos, además de revisiones de acceso. Usar para auditorías
  de asignación de roles, activación administrativa just-in-time o gobernanza de identidad
  Zero Trust en Entra/Azure AD.
domain: cybersecurity
subdomain: identity-access-management
tags:
- azure-ad
- pim
- entra-id
- just-in-time
- privileged-roles
- identity-governance
- zero-trust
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
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - defense-impairment
  techniques:
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
  - id: T1110.003
    name: 'Brute Force: Password Spraying'
    tactic: initial-access
    source: attack
  - id: F1005
    name: Account Manipulation
    tactic: positioning
    source: f3
  - id: F1005.002
    name: 'Account Manipulation: Add Authorized User'
    tactic: defense-impairment
    source: f3
---

# Implementar Azure AD Privileged Identity Management

## Descripción General

Microsoft Entra Privileged Identity Management (PIM) proporciona activación de roles basada en tiempo y aprobación para mitigar riesgos derivados del acceso excesivo, innecesario o indebido a recursos críticos. PIM reemplaza las asignaciones de privilegios permanentes por asignaciones elegibles que requieren que los usuarios activen explícitamente su rol antes de usarlo, con duración configurable, aplicación de MFA, flujos de aprobación y requisitos de justificación. Es un componente fundamental de la gobernanza de identidad Zero Trust en entornos Microsoft.


## Cuándo Usar

- Al desplegar o configurar capacidades de Azure AD Privileged Identity Management en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Licencia Microsoft Entra ID P2 o Microsoft Entra ID Governance
- Rol Global Administrator o Privileged Role Administrator
- Suscripción de Azure para gestión de roles de recursos de Azure
- MFA configurado para todos los usuarios privilegiados
- Microsoft Authenticator o llave FIDO2 para cuentas administrativas

## Conceptos Clave

### Tipos de Asignación

| Tipo | Comportamiento | Caso de Uso |
|------|----------------|-------------|
| Elegible | El usuario debe activar el rol antes de usarlo; expira tras la duración configurada | Trabajo administrativo diario |
| Activo | El rol siempre está activo; no requiere activación | Cuentas de servicio, cuentas break-glass |
| Limitado en el Tiempo | Cualquiera de los tipos con fechas explícitas de inicio/fin | Acceso temporal a proyectos o contratistas |

### Flujo de Activación PIM

```
User with Eligible Assignment
        │
        ├── Opens PIM portal → My Roles
        │
        ├── Clicks "Activate" on the desired role
        │
        ├── Provides justification and optional ticket number
        │
        ├── Completes MFA challenge (if required)
        │
        ├── [If approval required] → Notification sent to approvers
        │       │
        │       ├── Approver reviews and approves/denies
        │       └── User notified of decision
        │
        ├── Role activated for configured duration (e.g., 8 hours)
        │
        └── Role automatically deactivated when duration expires
```

### Tipos de Recursos Soportados

1. **Roles de Microsoft Entra**: Global Admin, Exchange Admin, Security Admin, etc.
2. **Roles de Recursos de Azure**: Owner, Contributor, User Access Administrator en suscripciones/grupos de recursos
3. **PIM para Grupos**: Gestión de membresía en grupos de seguridad privilegiados

## Flujo de Trabajo

### Paso 1: Planificar Asignaciones de Roles

Auditar las asignaciones permanentes actuales y determinar cuáles deben convertirse en elegibles:

| Rol Actual | Titulares Permanentes | Acción |
|------------|-----------------------|--------|
| Global Administrator | 2-3 admins | Convertir a elegible, mantener 1 break-glass activa |
| Exchange Administrator | Equipo de TI | Convertir todos a elegible |
| Security Administrator | Equipo SOC | Convertir a elegible |
| User Administrator | Mesa de ayuda | Convertir a elegible |
| Application Administrator | DevOps | Convertir a elegible |

Mejor práctica: mantener no más de 2 Global Administrators permanentes (cuentas break-glass).

### Paso 2: Configurar Ajustes de Rol

Para cada rol de directorio de Entra, configurar los ajustes de PIM:

**Mediante Microsoft Entra Admin Center:**
1. Navegar a Identity Governance > Privileged Identity Management > Microsoft Entra roles
2. Seleccionar "Settings" y elegir el rol a configurar
3. Configurar lo siguiente:

**Ajustes de Activación:**
- Duración máxima de activación: 8 horas (recomendado; máx. 72 horas)
- Requerir MFA al activar: Habilitado
- Requerir justificación: Habilitado
- Requerir información de ticket: Habilitado (para integración con gestión de cambios)
- Requerir aprobación: Habilitado para Global Admin, Security Admin

**Ajustes de Asignación:**
- Permitir asignación elegible permanente: No (establecer vencimiento)
- Expirar asignaciones elegibles después de: 6 meses (requiere recertificación)
- Permitir asignación activa permanente: Solo para cuentas break-glass
- Requerir MFA en asignación activa: Habilitado
- Requerir justificación en asignación activa: Habilitado

**Ajustes de Notificación:**
- Enviar correo cuando se asignen miembros elegibles: Asignadores de roles, admins
- Enviar correo cuando los miembros activen: Admins, equipo de seguridad
- Enviar correo cuando miembros elegibles activen roles: Titulares de rol

### Paso 3: Configurar Mediante Microsoft Graph API

```python
import requests

# Acquire token for Microsoft Graph
def get_graph_token(tenant_id, client_id, client_secret):
    url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    data = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "https://graph.microsoft.com/.default"
    }
    response = requests.post(url, data=data)
    return response.json()["access_token"]

# Create eligible role assignment
def create_eligible_assignment(token, role_definition_id, principal_id,
                                directory_scope="/", duration_hours=8):
    url = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleRequests"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }
    body = {
        "action": "adminAssign",
        "justification": "PIM eligible assignment",
        "roleDefinitionId": role_definition_id,
        "directoryScopeId": directory_scope,
        "principalId": principal_id,
        "scheduleInfo": {
            "startDateTime": "2025-01-01T00:00:00Z",
            "expiration": {
                "type": "afterDuration",
                "duration": "P180D"  # 180-day eligible window
            }
        }
    }
    response = requests.post(url, headers=headers, json=body)
    return response.json()

# Activate a role (user self-service)
def activate_role(token, role_definition_id, principal_id, justification,
                   duration_hours=8):
    url = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleRequests"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }
    body = {
        "action": "selfActivate",
        "principalId": principal_id,
        "roleDefinitionId": role_definition_id,
        "directoryScopeId": "/",
        "justification": justification,
        "scheduleInfo": {
            "startDateTime": None,  # Now
            "expiration": {
                "type": "afterDuration",
                "duration": f"PT{duration_hours}H"
            }
        }
    }
    response = requests.post(url, headers=headers, json=body)
    return response.json()
```

### Paso 4: Configurar Revisiones de Acceso

Configurar revisiones de acceso recurrentes para verificar que las asignaciones elegibles sigan siendo apropiadas:

1. Navegar a Identity Governance > Access Reviews > New Access Review
2. Configurar:
   - Alcance de la revisión: asignaciones de roles de Privileged Identity Management
   - Roles: seleccionar todos los roles críticos (Global Admin, Security Admin, etc.)
   - Revisores: gerentes o autorrevisión con justificación
   - Frecuencia: trimestral para roles críticos, semestral para otros
   - Aplicar resultados automáticamente: eliminar acceso en revisiones sin respuesta
   - Duración: 14 días para que respondan los revisores

### Paso 5: Configurar Alertas

Habilitar alertas de seguridad de PIM:

| Alerta | Disparador | Acción |
|--------|------------|--------|
| Demasiados Global Admins | > 5 Global Admins | Revisar y reducir |
| Roles asignados fuera de PIM | Asignación directa de rol | Investigar y convertir a PIM |
| Roles que no requieren MFA | Activación sin MFA | Habilitar requisito de MFA |
| Asignaciones elegibles obsoletas | Sin activación en 90 días | Revisar y posiblemente eliminar |
| Cuentas de servicio potencialmente obsoletas | Asignaciones activas sin uso | Investigar y descomisionar |

## Lista de Verificación de Validación

- [ ] Todas las asignaciones de roles privilegiados permanentes convertidas a elegibles (excepto break-glass)
- [ ] Cuentas break-glass configuradas como activas con alertas de monitoreo
- [ ] MFA requerido para todas las activaciones de rol
- [ ] Flujo de aprobación configurado para Global Administrator y Security Administrator
- [ ] Duración máxima de activación configurada en 8 horas o menos para roles críticos
- [ ] Asignaciones elegibles expiran tras 6 meses (requiere recertificación)
- [ ] Justificación e información de ticket requeridas para activaciones
- [ ] Notificaciones por correo configuradas para asignaciones y activaciones de rol
- [ ] Revisiones de acceso programadas trimestralmente para todos los roles privilegiados
- [ ] Alertas de PIM habilitadas y revisadas semanalmente
- [ ] Registros de auditoría reenviados al SIEM para monitoreo

## Referencias

- [Documentación de Microsoft Entra PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure)
- [Planificar un Despliegue de PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-deployment-plan)
- [Comenzar a Usar PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-getting-started)
- [API PIM de Microsoft Graph](https://learn.microsoft.com/en-us/graph/api/resources/privilegedidentitymanagementv3-overview)