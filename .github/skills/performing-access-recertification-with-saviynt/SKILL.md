---
name: realizar-recertificacion-de-accesos-con-saviynt
description: Configura y ejecuta campañas de recertificación de accesos en Saviynt
  Enterprise Identity Cloud para validar los derechos de acceso de los usuarios,
  revocar accesos excesivos y mantener el cumplimiento con SOX, SOC 2 y HIPAA. Úsalo
  al lanzar o gestionar campañas de certificación de usuarios/derechos, remediar
  hallazgos de revisión de accesos o documentar evidencia de gobernanza de identidades
  para una auditoría.
domain: cybersecurity
subdomain: identity-access-management
tags:
- saviynt
- recertificacion-de-accesos
- gobernanza-de-identidades
- cumplimiento
- campana-de-certificacion
- iga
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
- T1071
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - defense-impairment
  - resource-development
  techniques:
  - id: T1586
    name: Compromise Accounts
    tactic: resource-development
    source: attack
  - id: F1033
    name: Insider Access Abuse
    tactic: initial-access
    source: f3
  - id: F1005
    name: Account Manipulation
    tactic: positioning
    source: f3
  - id: F1005.002
    name: 'Account Manipulation: Add Authorized User'
    tactic: positioning
    source: f3
  - id: F1005.007
    name: 'Account Manipulation: Enable Account Features'
    tactic: defense-impairment
    source: f3
---

# Recertificación de accesos con Saviynt

## Descripción general

La recertificación de accesos (también denominada certificación o revisión de accesos) es un proceso periódico en el que revisores designados validan que los usuarios tengan el acceso adecuado a los sistemas y datos. Saviynt Enterprise Identity Cloud (EIC) automatiza este proceso mediante campañas de certificación que presentan a los revisores las asignaciones de acceso actuales y recogen decisiones de aprobación, revocación o certificación condicional. Las campañas pueden activarse de forma programada (trimestral, semestral), por eventos (transferencia de departamento, cambio de rol) o bajo demanda. Saviynt ofrece funciones de inteligencia como puntuación de riesgo, análisis de uso y análisis de grupos de pares para ayudar a los revisores a tomar decisiones informadas.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren recertificación de accesos con Saviynt
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Inquilino de Saviynt Enterprise Identity Cloud (EIC) con acceso de administrador
- Datos de identidad sincronizados desde fuentes autoritativas (RR. HH., AD, nube)
- Datos de derechos de acceso (entitlements) importados desde las aplicaciones objetivo
- Roles de certificador asignados (gerentes, propietarios de aplicaciones, propietarios de datos)
- Plantillas de campaña definidas para cada tipo de certificación

## Conceptos fundamentales

### Tipos de campaña

| Tipo | Alcance | Disparador | Certificador |
|------|-------|---------|-----------|
| Gerente de usuario | Todo el acceso de los usuarios bajo un gerente | Programada (trimestral) | Gerente directo |
| Propietario de derecho | Todos los usuarios con un derecho específico | Programada (semestral) | Propietario del derecho/app |
| Aplicación | Todo el acceso a una aplicación específica | Programada | Propietario de la aplicación |
| Basada en roles | Todos los usuarios asignados a un rol específico | Programada | Propietario del rol |
| Basada en eventos | Usuarios cuyos atributos cambiaron | Disparador por cambio de atributo | Nuevo gerente |
| Microcertificación | Un solo usuario, un solo derecho | Bajo demanda | Gerente o propietario |

### Decisiones de certificación

| Decisión | Efecto | Caso de uso |
|----------|--------|----------|
| Certificar (Aprobar) | Se mantiene el acceso | El acceso sigue siendo necesario |
| Revocar | Se crea un ticket de eliminación de acceso | El acceso ya no es necesario |
| Certificar condicionalmente | Se mantiene el acceso con condiciones | Acceso necesario temporalmente; volver a revisar |
| Delegar | Reasigna a otro certificador | El certificador no tiene conocimiento para decidir |
| Abstenerse | No se registra decisión | Conflicto de intereses |

### Ciclo de vida de la campaña

```
CONFIGURATION → PREVIEW → ACTIVE → IN PROGRESS → COMPLETED → REMEDIATION
       │            │         │          │             │            │
       │            │         │          │             │            └── Revoke tickets
       │            │         │          │             │                executed
       │            │         │          │             │
       │            │         │          │             └── All decisions
       │            │         │          │                 collected
       │            │         │          │
       │            │         │          └── Certifiers reviewing
       │            │         │              and making decisions
       │            │         │
       │            │         └── Campaign launched,
       │            │             notifications sent
       │            │
       │            └── Read-only preview for validation
       │
       └── Campaign parameters defined
```

## Flujo de trabajo

### Paso 1: Configurar la plantilla de campaña

En la consola de administración de Saviynt:

1. Ve a **Certifications > Campaign > Create New Campaign**
2. Define los parámetros de la campaña:

| Parámetro | Valor |
|-----------|-------|
| Nombre de campaña | Revisión de accesos de gerentes Q1 2025 |
| Tipo de campaña | User Manager |
| Descripción | Revisión trimestral de todo el acceso de usuarios |
| Tipo de certificador | Manager (dinámico - gerente directo del usuario) |
| Certificador secundario | Application Owner (respaldo si el gerente no está disponible) |
| Fecha de vencimiento | 14 días desde el lanzamiento |
| Calendario de recordatorios | Día 7, día 10, día 13 |
| Escalamiento | Revocación automática en el día 15 si no hay decisión |

3. Configura los filtros de alcance:
   - Incluir: Todos los usuarios activos
   - Excluir: Cuentas de servicio, cuentas de emergencia (break-glass)
   - Filtro de aplicaciones: Todas las aplicaciones conectadas

4. Configura las funciones de inteligencia:
   - Habilitar puntuación de riesgo (resaltar derechos de alto riesgo)
   - Habilitar datos de uso (mostrar fecha de último acceso)
   - Habilitar análisis de pares (comparar acceso con el grupo de pares)
   - Habilitar marcado de violaciones de SoD

### Paso 2: Configurar la experiencia del certificador

Personaliza lo que ven los certificadores durante la revisión:

**Columnas mostradas:**
- Nombre y cargo del usuario
- Nombre de la aplicación
- Nombre del derecho o rol
- Puntuación de riesgo (1-10)
- Fecha de último acceso
- Comparación con el grupo de pares (% de pares con el mismo acceso)
- Indicador de violación de SoD

**Opciones de decisión:**
- Certificar con justificación (texto libre)
- Revocar con motivo (desplegable: ya no es necesario, conflicto SoD, cambio de rol)
- Certificar condicionalmente con fecha de vencimiento

**Acciones masivas:**
- Certificar todos los elementos de bajo riesgo
- Revocar todos los elementos sin acceso en los últimos 90 días o más
- Filtrar por aplicación, nivel de riesgo o estado de SoD

### Paso 3: Lanzar la campaña mediante API

```python
import requests

SAVIYNT_URL = "https://tenant.saviyntcloud.com"
SAVIYNT_TOKEN = "your-api-token"

def create_certification_campaign(campaign_config):
    """Create and launch a Saviynt certification campaign."""
    headers = {
        "Authorization": f"Bearer {SAVIYNT_TOKEN}",
        "Content-Type": "application/json"
    }

    # Create campaign
    response = requests.post(
        f"{SAVIYNT_URL}/ECM/api/v5/createCampaign",
        headers=headers,
        json={
            "campaignname": campaign_config["name"],
            "campaigntype": campaign_config["type"],
            "description": campaign_config["description"],
            "certifier": campaign_config["certifier_type"],
            "duedate": campaign_config["due_date"],
            "reminderdays": campaign_config["reminder_days"],
            "autorevoke": campaign_config.get("auto_revoke", True),
            "autorevokedays": campaign_config.get("auto_revoke_days", 15),
            "scope": campaign_config.get("scope", {}),
        }
    )
    response.raise_for_status()
    campaign_id = response.json().get("campaignId")

    # Launch campaign
    launch_response = requests.post(
        f"{SAVIYNT_URL}/ECM/api/v5/launchCampaign",
        headers=headers,
        json={"campaignId": campaign_id}
    )
    launch_response.raise_for_status()

    return {
        "campaign_id": campaign_id,
        "status": "launched",
        "certifications_created": launch_response.json().get("certificationCount", 0)
    }

def get_campaign_status(campaign_id):
    """Get current status and progress of a campaign."""
    headers = {"Authorization": f"Bearer {SAVIYNT_TOKEN}"}
    response = requests.get(
        f"{SAVIYNT_URL}/ECM/api/v5/getCampaignDetails",
        headers=headers,
        params={"campaignId": campaign_id}
    )
    response.raise_for_status()
    data = response.json()

    return {
        "campaign_id": campaign_id,
        "status": data.get("status"),
        "total_items": data.get("totalLineItems", 0),
        "certified": data.get("certifiedCount", 0),
        "revoked": data.get("revokedCount", 0),
        "pending": data.get("pendingCount", 0),
        "completion_rate": data.get("completionPercentage", 0),
    }
```

### Paso 4: Supervisar el progreso de la campaña

Haz seguimiento al progreso de la certificación y envía escalamientos:

- **Panel de control**: Saviynt ofrece un panel en tiempo real con tasas de finalización
- **Recordatorios**: Recordatorios automáticos por correo electrónico en intervalos configurados
- **Escalamiento**: Si el certificador no responde antes de la fecha límite, escala a su superior o revoca automáticamente
- **Delegación**: Permite a los certificadores delegar elementos específicos a propietarios de aplicaciones

### Paso 5: Ejecutar la remediación

Una vez cerrada la campaña:

1. **Remediación automática**: Saviynt crea automáticamente tareas de aprovisionamiento para revocar el acceso denegado
2. **Integración con tickets**: Las tareas de revocación generan tickets en ServiceNow/Jira para su seguimiento
3. **Periodo de gracia**: Configura un periodo de gracia (por ejemplo, 5 días hábiles) antes de eliminar el acceso de forma efectiva
4. **Verificación**: Tras la revocación, verifica que el acceso haya sido eliminado en los sistemas objetivo
5. **Pista de auditoría**: Todas las decisiones, revocaciones y remediaciones quedan registradas como evidencia de cumplimiento

## Lista de verificación de validación

- [ ] Plantillas de campaña configuradas para cada tipo de certificación
- [ ] Roles de certificador asignados (gerentes, propietarios de apps, propietarios de datos)
- [ ] Puntuación de riesgo y análisis de uso habilitados
- [ ] Detección de violaciones de SoD configurada
- [ ] Calendarios de recordatorios y escalamiento definidos
- [ ] Política de revocación automática configurada para certificadores sin respuesta
- [ ] Campaña lanzada y certificadores notificados
- [ ] Tasa de finalización de campaña > 95% antes del cierre
- [ ] Tareas de revocación creadas para todos los derechos denegados
- [ ] Remediación completada dentro del SLA
- [ ] Informe de campaña generado para auditoría de cumplimiento
- [ ] Evidencia archivada durante el periodo de retención normativa

## Referencias

- [Documentación de campañas y certificaciones de Saviynt](https://docs.saviyntcloud.com/bundle/EIC-Admin-25/page/Content/Chapter15-Campaigns-and-Certifications/Campaigns.htm)
- [Saviynt: Simplifying Certifications with Intelligence](https://saviynt.com/blog/simplifying-certifications-with-intelligence)
- [Saviynt: Revisiones avanzadas de acceso](https://oxfordcomputergroup.com/resources/saviynt-advanced-access-reviews/)
- [ISACA: Mejores prácticas de recertificación de accesos](https://www.isaca.org/)
