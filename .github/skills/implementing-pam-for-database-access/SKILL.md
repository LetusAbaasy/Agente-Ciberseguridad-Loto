---
name: implementacion-de-pam-para-acceso-a-bases-de-datos
description: Despliega gestión de acceso privilegiado (PAM) para sistemas de bases de datos,
  incluidos Oracle, SQL Server, PostgreSQL y MySQL, abarcando la configuración de proxy de
  sesiones, bóveda de credenciales, auditoría de consultas, generación dinámica de credenciales
  y roles de base de datos con mínimo privilegio. Usar al asegurar el acceso de DBA, implementar
  controles PAM para bases de datos o auditar sesiones privilegiadas de bases de datos.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identidad
- control-de-acceso
- acceso-privilegiado
- pam
- base-de-datos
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
---
# Implementación de PAM para acceso a bases de datos

## Descripción general
Despliegue gestión de acceso privilegiado (PAM) para sistemas de bases de datos, incluidos Oracle, SQL Server, PostgreSQL y MySQL. Abarca la configuración de proxy de sesiones, la bóveda de credenciales, la auditoría de consultas, la generación dinámica de credenciales y los roles de base de datos con mínimo privilegio.

## Cuándo usarlo

- Al implementar o configurar capacidades de PAM para acceso a bases de datos en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Requisitos previos

- Familiaridad con los conceptos y herramientas de gestión de identidades y acceso
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias obligatorias instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Objetivos
- Implementar una capacidad integral de PAM para acceso a bases de datos
- Establecer procesos automatizados de descubrimiento y monitoreo
- Integrar con herramientas empresariales de IAM y seguridad
- Generar documentación e informes listos para auditoría
- Alinear con los requisitos de control de acceso de NIST 800-53

## Controles de seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Gestión de cuentas | AC-2 | Gestión del ciclo de vida |
| Aplicación de acceso | AC-3 | Control de acceso basado en políticas |
| Mínimo privilegio | AC-6 | Permisos mínimos necesarios |
| Registro de auditoría | AU-3 | Eventos de autenticación y acceso |
| Identificación | IA-2 | Identificación de usuarios y servicios |

## Verificación
- [ ] Implementación probada en un entorno no productivo
- [ ] Políticas de seguridad configuradas y aplicadas
- [ ] Registro de auditoría habilitado y reenviado al SIEM
- [ ] Documentación y manuales operativos completos
- [ ] Evidencia de cumplimiento generada
