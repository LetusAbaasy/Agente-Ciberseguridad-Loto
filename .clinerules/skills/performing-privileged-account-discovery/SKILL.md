---
name: descubrimiento-de-cuentas-privilegiadas
description: Descubre e inventaria cuentas privilegiadas en toda la infraestructura empresarial, incluyendo administradores de dominio, administradores locales, cuentas de servicio, administradores de bases de datos, roles IAM en la nube y cuentas de administración de aplicaciones, utilizando escaneo automatizado y clasificación de riesgos. Úsese al construir un inventario de cuentas privilegiadas, incorporar cuentas a una solución PAM o definir qué cuentas requieren controles de acceso privilegiado.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identidad
- control-de-acceso
- acceso-privilegiado
- descubrimiento
- inventario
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
# Descubrimiento de Cuentas Privilegiadas

## Descripción General
Descubra e inventarie todas las cuentas privilegiadas en toda la infraestructura empresarial, incluyendo administradores de dominio, administradores locales, cuentas de servicio, administradores de bases de datos, roles IAM en la nube y cuentas de administración de aplicaciones. Cubre escaneo automatizado, clasificación de riesgos e incorporación a PAM.


## Cuándo Usar

- Al realizar evaluaciones de seguridad que involucren descubrimiento de cuentas privilegiadas
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de gestión de identidades y accesos (IAM)
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización apropiada para cualquier actividad de prueba

## Objetivos
- Implementar una capacidad integral de descubrimiento de cuentas privilegiadas
- Establecer procesos automatizados de descubrimiento y monitoreo
- Integrar con herramientas empresariales de IAM y seguridad
- Generar documentación e informes listos para cumplimiento
- Alinear con los requisitos de control de acceso de NIST 800-53

## Controles de Seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Gestión de Cuentas | AC-2 | Gestión del ciclo de vida |
| Aplicación de Acceso | AC-3 | Control de acceso basado en políticas |
| Privilegio Mínimo | AC-6 | Permisos mínimos necesarios |
| Registro de Auditoría | AU-3 | Eventos de autenticación y acceso |
| Identificación | IA-2 | Identificación de usuarios y servicios |

## Verificación
- [ ] Implementación probada en entorno no productivo
- [ ] Políticas de seguridad configuradas y aplicadas
- [ ] Registro de auditoría habilitado y reenviado al SIEM
- [ ] Documentación y runbooks completos
- [ ] Evidencia de cumplimiento generada
