---
name: revision-de-acceso-de-cuentas-privilegiadas
description: Realiza revisiones sistemáticas de cuentas privilegiadas para validar derechos de acceso, identificar permisos excesivos u obsoletos y aplicar el principio de privilegio mínimo en toda la infraestructura PAM. Úsese al auditar accesos privilegiados para cumplimiento, recertificación periódica de accesos o investigar si los privilegios siguen justificados.
domain: cybersecurity
subdomain: identity-access-management
tags:
- pam
- revision-de-acceso
- cuentas-privilegiadas
- privilegio-minimo
- cumplimiento
- auditoria
- gobernanza-de-identidades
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
---

# Revisión de Acceso de Cuentas Privilegiadas

## Descripción General

La Revisión de Acceso de Cuentas Privilegiadas es un proceso crítico de gobernanza de identidades que valida si los usuarios con permisos elevados aún requieren su acceso. Esta revisión abarca administradores de dominio, cuentas de servicio, administradores de bases de datos, roles IAM en la nube y cuentas privilegiadas a nivel de aplicación. Las revisiones periódicas de acceso son exigidas por los marcos de cumplimiento SOC 2, PCI DSS, HIPAA y SOX, y generalmente se requieren trimestralmente para cuentas de alto privilegio.


## Cuándo Usar

- Al realizar evaluaciones de seguridad que involucren revisión de acceso de cuentas privilegiadas
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Solución PAM desplegada (CyberArk, BeyondTrust, Delinea o equivalente)
- Plataforma de gobernanza de identidades (SailPoint, Saviynt o equivalente)
- Inventario completo de cuentas privilegiadas en todas las plataformas
- Política definida de revisión de acceso con SLA y procedimientos de escalamiento
- Revisores designados (propietarios de cuentas, gerentes, equipo de seguridad)

## Conceptos Fundamentales

### Categorías de Cuentas Privilegiadas

| Categoría | Ejemplos | Nivel de Riesgo | Frecuencia de Revisión |
|-----------|----------|-----------------|------------------------|
| Administradores de Dominio | Enterprise Admin, Domain Admin, Schema Admin | Crítico | Mensual |
| Cuentas de Servicio | Servicio SQL, agentes de respaldo, agentes de monitoreo | Alto | Trimestral |
| Cloud IAM | AWS root, Azure Global Admin, GCP Owner | Crítico | Mensual |
| Administrador de Base de Datos | Cuentas DBA, cuentas sa/sys | Alto | Trimestral |
| Administrador de Aplicación | Roles de administración de apps, claves API con alcance admin | Medio | Semestral |
| Emergencia / Break-glass | Cuentas firecall, acceso de emergencia | Crítico | Tras cada uso |

### Marco de Revisión de Cuatro Pilares

```
DISCOVER                    VALIDATE                    REMEDIATE                 MONITOR
    │                           │                           │                       │
    ├─ Enumerate all            ├─ Verify business          ├─ Remove excess        ├─ Continuous
    │  privileged accounts      │  justification            │  privileges           │  monitoring
    │                           │                           │                       │
    ├─ Identify orphaned        ├─ Confirm account          ├─ Disable orphaned     ├─ Anomaly
    │  accounts                 │  ownership                │  accounts             │  detection
    │                           │                           │                       │
    ├─ Map permissions to       ├─ Check compliance         ├─ Enforce password     ├─ Session
    │  business roles           │  with policies            │  rotation             │  recording
    │                           │                           │                       │
    └─ Classify by risk         └─ Review last usage        └─ Implement JIT        └─ Audit
       level                       and activity                access                  logging
```

## Flujo de Trabajo

### Paso 1: Descubrimiento e Inventario de Cuentas

Enumere todas las cuentas privilegiadas en el entorno:

**Active Directory:**
- Grupos Domain Admins, Enterprise Admins, Schema Admins
- Cuentas con atributo `AdminCount=1`
- Cuentas de servicio con SPN (Service Principal Names)
- Cuentas con derechos de delegación (sin restricciones / restringida)

**Plataformas en la Nube:**
- AWS: usuarios/roles IAM con `AdministratorAccess`, `PowerUserAccess` o permisos `iam:*`
- Azure: roles Global Administrator, Privileged Role Administrator, Security Administrator
- GCP: roles Owner, Editor a nivel de organización/proyecto

**Bases de Datos:**
- SQL Server: roles fijos `sysadmin`, `db_owner`, `securityadmin`
- Oracle: privilegios `DBA`, `SYSDBA`, `SYSOPER`
- PostgreSQL: atributos `superuser`, `createrole`, `createdb`

### Paso 2: Establecer Criterios de Revisión

Cada cuenta privilegiada debe evaluarse según:

1. **Justificación de Negocio**: ¿El rol actual del usuario requiere este privilegio?
2. **Privilegio Mínimo**: ¿Puede realizarse la tarea con menores privilegios?
3. **Actividad de la Cuenta**: ¿Ha estado activa la cuenta en los últimos 90 días?
4. **Estado de Cumplimiento**: ¿La cuenta cumple la política de contraseñas y requisitos de MFA?
5. **Segregación de Funciones**: ¿El acceso crea conflictos de SoD?
6. **Propiedad**: ¿Hay un propietario responsable asignado y activo?

### Paso 3: Realizar la Revisión

Para cada cuenta, el revisor designado debe:

1. Revisar los detalles de la cuenta, permisos y fecha de última actividad
2. Aprobar (certificar) el acceso si aún se requiere con justificación documentada
3. Revocar el acceso si ya no es necesario o el revisor no puede justificar el privilegio
4. Marcar para investigación si se detecta actividad anómala o violaciones de política
5. Escalar si el revisor no puede tomar una determinación

Matriz de decisión:

| Condición | Acción |
|-----------|--------|
| Usuario activo, privilegio justificado | Certificar: mantener acceso |
| Usuario activo, privilegio excesivo | Remediar: reducir a privilegio mínimo |
| Inactiva > 90 días | Deshabilitar cuenta, notificar al propietario |
| Sin propietario identificado | Deshabilitar cuenta, escalar a seguridad |
| Conflicto de SoD detectado | Remediar: reasignar o añadir controles compensatorios |
| Cuenta Break-glass | Verificar que el último uso fue autorizado, restablecer credenciales |

### Paso 4: Remediación y Aplicación

Una vez finalizadas las revisiones:

- Revocar acceso para cuentas que no fueron certificadas dentro del período SLA
- Implementar revocación automática para cuentas no revisadas en 14 días
- Rotar credenciales para todas las cuentas privilegiadas certificadas
- Convertir privilegios permanentes a acceso justo a tiempo (JIT) donde sea posible
- Actualizar la bóveda PAM con el inventario actual de cuentas

### Paso 5: Informes y Documentación

Genere informes de revisión que incluyan:

- Total de cuentas revisadas frente al total en alcance
- Tasa de certificación (aprobadas frente a revocadas)
- Tiempo promedio de finalización de la revisión
- Revisiones vencidas y escalamientos
- Acciones de remediación tomadas
- Comparación con el ciclo de revisión anterior

## Lista de Verificación de Validación

- [ ] Inventario completo de todas las cuentas privilegiadas documentado
- [ ] Todas las cuentas asignadas a un propietario/revisor responsable
- [ ] Criterios de revisión y matriz de decisión definidos
- [ ] Revisores completaron la certificación dentro del SLA (14 días)
- [ ] Cuentas revocadas deshabilitadas y credenciales rotadas
- [ ] Cuentas huérfanas identificadas y deshabilitadas
- [ ] Cuentas de servicio revisadas para privilegio mínimo
- [ ] Cuentas break-glass auditadas únicamente para uso autorizado
- [ ] Informe de revisión generado con métricas y tendencias
- [ ] Tickets de remediación creados y rastreados hasta su cierre
- [ ] Evidencia preservada para auditoría de cumplimiento

## Referencias

- [NIST SP 800-53 AC-2: Account Management](https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-2/)
- [CIS Controls v8 - Control 5: Account Management](https://www.cisecurity.org/controls/account-management)
- [Netwrix PAM Best Practices Guide](https://netwrix.com/en/resources/guides/privileged-account-management-best-practices/)
- [StrongDM PAM Best Practices 2025](https://www.strongdm.com/blog/privileged-access-management-best-practices)
