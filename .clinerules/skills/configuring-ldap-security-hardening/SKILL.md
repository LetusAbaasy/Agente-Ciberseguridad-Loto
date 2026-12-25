---
name: configuración-de-hardening-de-ldap
description: Refuerza los servicios de directorio LDAP contra la recolección de credenciales, inyección LDAP, vinculación anónima y bypass de canalización mediante el enfoque de LDAPS, canalización y firma LDAP. Utilice cuando se deba proteger un entorno LDAP o Active Directory frente a estas clases de ataque o al auditar configuraciones de servicios de directorio para estas vulnerabilidades.
domain: ciberseguridad
subdomain: gestión-de-identidad-y-acceso
tags:
- iam
- identidad
- control-de-acceso
- ldap
- servicios-de-directorio
- hardening
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1087.002
- T1110.003
- T1557.001
- T1040
- T1078.002
mitre_f3:
  tactics:
  - initial-access
  - positioning
  techniques:
  - id: T1110.003
    name: 'Fuerza bruta: Spraying de contraseñas'
    tactic: initial-access
    source: attack
  - id: T1110
    name: Fuerza bruta
    tactic: initial-access
    source: attack
  - id: F1006
    name: Tomar control de cuenta
    tactic: initial-access
    source: f3
  - id: T1557
    name: Adversario en el medio
    tactic: positioning
    source: attack
---
# Configuración de Hardening de LDAP

## Visión general
Refuerza los servicios de directorio LDAP frente a ataques comunes, incluyendo recolección de credenciales, inyección LDAP, vinculación anónima y bypass de canalización. Cubre el enfoque de LDAPS, canalización, firma LDAP, listas de control de acceso y monitoreo de ataques basados en LDAP.

## Cuándo usar

- Cuando se implemente o configure la capacidad de hardening de LDAP en su entorno
- Cuando se establezcan controles de seguridad alineados con requisitos de cumplimiento
- Cuando se construya o mejore la arquitectura de seguridad en este dominio
- Cuando se realicen evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de gestión de identidad y acceso
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Objetivos

- Implementar una capacidad completa de hardening de LDAP
- Establecer procesos automatizados de descubrimiento y monitoreo
- Integrarse con herramientas empresariales de IAM y seguridad
- Generar documentación y informes listos para cumplimiento
- Alinear con los requisitos de control de acceso de NIST 800-53

## Controles de seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Gestión de cuentas | AC-2 | Gestión del ciclo de vida |
| Enfoque de acceso | AC-3 | Control de acceso basado en políticas |
| Principio de privilegio mínimo | AC-6 | Permisos mínimos necesarios |
| Registro de auditoría | AU-3 | Eventos de autenticación y acceso |
| Identificación | IA-2 | Identificación de usuarios y servicios |