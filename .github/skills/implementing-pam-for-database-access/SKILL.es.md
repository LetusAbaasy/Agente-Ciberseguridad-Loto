---
name: implementing-pam-for-database-access
description: Implementa la gestión de acceso privilegiado para sistemas de bases de datos, incluidos Oracle, SQL Server, PostgreSQL y MySQL, con configuración de proxy de sesiones, almacenamiento seguro de credenciales, auditoría de consultas, generación dinámica de credenciales y roles de base de datos con mínimo privilegio. Úsalo al proteger el acceso de administradores de bases de datos, implementar controles PAM para bases de datos o auditar sesiones privilegiadas de bases de datos.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identity
- access-control
- privileged-access
- pam
- database
- dba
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
- T1003
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - resource-development
  techniques:
  - id: T1586
    name: Compromise Accounts
    tactic: resource-development
    source: attack
  - id: T1110
    name: Brute Force
    tactic: initial-access
    source: attack
  - id: F1033
    name: Insider Access Abuse
    tactic: initial-access
    source: f3
  - id: F1005.004
    name: 'Account Manipulation: Change Account Details'
    tactic: positioning
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
language: es
---
# Implementación de PAM para el acceso a bases de datos

## Descripción general
Implementa la gestión de acceso privilegiado para sistemas de bases de datos, incluidos Oracle, SQL Server, PostgreSQL y MySQL. Abarca la configuración de proxies de sesión, el almacenamiento seguro de credenciales, la auditoría de consultas, la generación dinámica de credenciales y los roles de base de datos con mínimo privilegio.

## Cuándo utilizarlo

- Al implementar o configurar capacidades de PAM para el acceso a bases de datos en tu entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este ámbito
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de gestión de identidades y accesos
- Acceso a un entorno de prueba o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias necesarias instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos
- Implementar una capacidad integral de PAM para el acceso a bases de datos
- Establecer procesos automatizados de descubrimiento y monitorización
- Integrar con las herramientas empresariales de IAM y seguridad
- Generar documentación e informes listos para auditorías de cumplimiento
- Alinearse con los requisitos de control de acceso de NIST 800-53

## Controles de seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Gestión de cuentas | AC-2 | Gestión del ciclo de vida |
| Aplicación del acceso | AC-3 | Control de acceso basado en políticas |
| Mínimo privilegio | AC-6 | Permisos estrictamente necesarios |
| Registro de auditoría | AU-3 | Eventos de autenticación y acceso |
| Identificación | IA-2 | Identificación de usuarios y servicios |

## Verificación
- [ ] Implementación probada en un entorno no productivo
- [ ] Políticas de seguridad configuradas y aplicadas
- [ ] Registro de auditoría habilitado y reenviado al SIEM
- [ ] Documentación y runbooks completados
- [ ] Evidencias de cumplimiento generadas
