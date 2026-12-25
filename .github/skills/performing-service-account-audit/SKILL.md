---
name: auditoria-de-cuentas-de-servicio
description: Audita cuentas de servicio en toda la infraestructura empresarial para identificar cuentas huérfanas, con privilegios excesivos y no conformes. Esta habilidad cubre el descubrimiento de cuentas de servicio en Active Directory, plataformas en la nube, bases de datos y aplicaciones.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identidad
- control-de-acceso
- cuentas-de-servicio
- auditoria
- gobernanza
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
- T1069
---
# Auditoría de Cuentas de Servicio

## Descripción General
Audite las cuentas de servicio en toda la infraestructura empresarial para identificar cuentas huérfanas, con privilegios excesivos y no conformes. Esta habilidad cubre el descubrimiento de cuentas de servicio en Active Directory, plataformas en la nube, bases de datos y aplicaciones, evaluando niveles de privilegio, identificando propietarios faltantes y aplicando políticas de ciclo de vida.


## Cuándo Usar

- Al realizar evaluaciones de seguridad que involucren auditoría de cuentas de servicio
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de gestión de identidades y accesos (IAM)
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización apropiada para cualquier actividad de prueba

## Objetivos
- Descubrir todas las cuentas de servicio en AD, la nube, bases de datos y aplicaciones
- Identificar cuentas huérfanas sin propietario válido o aplicación asociada
- Evaluar niveles de privilegio y marcar cuentas de servicio con privilegios excesivos
- Verificar contraseñas que no rotan y autenticación débil
- Mapear dependencias de cuentas de servicio para una remediación segura
- Generar informes de cumplimiento para auditorías SOX, PCI DSS e HIPAA

## Conceptos Clave

### Tipos de Cuentas de Servicio
1. **Cuentas de Servicio de AD**: Servicios de Windows, tareas programadas, grupos de aplicaciones IIS
2. **Cuentas de Servicio Administradas (gMSA)**: Rotación automática de contraseñas gestionada por AD
3. **Cuentas de Servicio IAM en la Nube**: Roles/usuarios IAM de AWS, entidades de servicio de Azure, cuentas de servicio de GCP
4. **Cuentas de Servicio de Base de Datos**: Cuentas de conexión de aplicaciones, cuentas de replicación
5. **Cuentas de Servicio de Aplicación**: Claves API, cuentas de bot, cuentas de integración

### Dimensiones de la Auditoría
- **Propiedad**: ¿Quién es responsable de esta cuenta?
- **Propósito**: ¿Qué aplicación o servicio utiliza esta cuenta?
- **Privilegios**: ¿Qué permisos tiene esta cuenta?
- **Autenticación**: ¿Cómo se autentica esta cuenta (contraseña, clave, certificado)?
- **Rotación**: ¿Cuándo se cambió por última vez la credencial?
- **Actividad**: ¿Cuándo se utilizó por última vez esta cuenta?

## Flujo de Trabajo

### Paso 1: Descubrimiento - Active Directory
1. Consultar AD para todas las cuentas de servicio (filtrar por descripción, OU, convención de nombres)
2. Identificar cuentas con `ServicePrincipalName` configurado
3. Listar cuentas en grupos privilegiados (Domain Admins, Enterprise Admins)
4. Verificar gMSA frente a cuentas de servicio tradicionales
5. Identificar cuentas con la bandera `PasswordNeverExpires`

### Paso 2: Descubrimiento - Plataformas en la Nube
- **AWS**: Listar usuarios IAM con claves de acceso, verificar fecha de último uso, identificar roles sin usar
- **Azure**: Enumerar entidades de servicio, registros de aplicaciones, identidades administradas
- **GCP**: Listar cuentas de servicio, verificar antigüedad de claves, identificar permisos no utilizados

### Paso 3: Evaluación
- Marcar cuentas con pertenencia a grupos administrativos/privilegiados
- Verificar antigüedad de contraseña frente a la política de rotación (máximo 90 días)
- Identificar cuentas sin actividad de inicio de sesión en más de 90 días
- Verificar propiedad de la cuenta frente a CMDB/inventario de activos
- Comprobar credenciales compartidas (mismo hash de contraseña entre cuentas)

### Paso 4: Clasificación de Riesgos
- **Crítico**: Privilegios de administrador de dominio/nube, sin rotación de contraseñas
- **Alto**: Acceso a datos sensibles, sin propietario identificado
- **Medio**: Permisos estándar de servicio, contraseña con más de 90 días
- **Bajo**: Acceso de solo lectura, credenciales administradas (gMSA, identidad administrada)

### Paso 5: Remediación
- Deshabilitar cuentas huérfanas tras validación con equipos de aplicaciones
- Convertir cuentas de servicio tradicionales a gMSA siempre que sea posible
- Rotar credenciales que superen el umbral de la política
- Reducir privilegios al mínimo requerido
- Asignar propietarios y documentar dependencias

## Controles de Seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Gestión de Cuentas | AC-2 | Ciclo de vida de cuentas de servicio |
| Revisión de Cuentas | AC-2(3) | Revisión periódica de cuentas |
| Privilegio Mínimo | AC-6 | Permisos mínimos de cuentas de servicio |
| Gestión de Autenticadores | IA-5 | Rotación de credenciales de servicio |
| Revisión de Auditoría | AU-6 | Revisión de actividad de cuentas de servicio |

## Errores Comunes
- Deshabilitar cuentas de servicio sin verificar primero las dependencias de la aplicación
- No descubrir cuentas de servicio fuera de Active Directory
- Pasar por alto entidades de servicio en la nube e identidades administradas
- No comprobar derechos de inicio de sesión interactivo en cuentas de servicio
- No documentar dependencias antes de la remediación

## Verificación
- [ ] Cuentas de servicio inventariadas en todas las plataformas
- [ ] Cada cuenta tiene un propietario asignado
- [ ] Cuentas de servicio privilegiadas documentadas con justificación
- [ ] Cumplimiento de rotación de contraseñas verificado
- [ ] Cuentas huérfanas marcadas para remediación
- [ ] Candidatos de migración a gMSA identificados
- [ ] Informe de cumplimiento generado
