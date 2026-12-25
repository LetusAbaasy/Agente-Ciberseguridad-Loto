---
name: configuración-del-modelo-de-niveles-en-active-directory
description: Implementa el modelo de administración en niveles del Entorno de Administración de Seguridad Mejorado (ESAE) de Microsoft para Active Directory, cubriendo la separación de niveles 0/1/2, estaciones de trabajo con acceso privilegiado (PAWs), diseño de bosque administrativo y silos de políticas de autenticación. Úsalo al diseñar o endurecer la arquitectura de acceso privilegiado en AD, segmentando cuentas de Administrador de Dominio/Administrador de Empresa en niveles, o conteniendo el movimiento lateral y el robo de credenciales (pass-the-hash, Kerberoasting, golden tickets).
domain: ciberseguridad
subdomain: gestión-de-identidad-y-acceso
tags:
- iam
- identidad
- control-de-acceso
- active-directory
- modelo-en-niveles
- paw
- esae
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078.002
- T1550.002
- T1550.003
- T1003.001
- T1021
---
# Configuración del Modelo de Niveles en Active Directory

## Visión general
Implementa el modelo de administración en niveles del Entorno de Administración de Seguridad Mejorado (ESAE) de Microsoft para Active Directory. Cubre la separación de niveles 0/1/2, estaciones de trabajo con acceso privilegiado (PAWs), diseño de bosque administrativo, silos de políticas de autenticación y mitigación del robo de credenciales.

## Cuándo usarlo

- Cuando se implemente o configure la capacidad del modelo de niveles en Active Directory en tu entorno
- Cuando se establezcan controles de seguridad alineados con requisitos de cumplimiento
- Cuando se construya o mejore la arquitectura de seguridad en este dominio
- Cuando se realicen evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de gestión de identidad y acceso
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Objetivos

- Implementar la capacidad completa de configuración del modelo de niveles en Active Directory
- Establecer procesos automatizados de descubrimiento y monitoreo
- Integrarse con herramientas empresariales de IAM y seguridad
- Generar documentación y informes listos para cumplimiento
- Alinear con los requisitos de control de acceso de NIST 800-53

## Controles de Seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Gestión de cuentas | AC-2 | Gestión del ciclo de vida |
| Enfoque de acceso | AC-3 | Control de acceso basado en políticas |
| Principio de privilegio mínimo | AC-6 | Permisos mínimos necesarios |
| Registro de auditoría | AU-3 | Eventos de autenticación y acceso |
| Identificación | IA-2 | Identificación de usuarios y servicios |

## Verificación
- [ ] Implementación probada en entorno no productivo
- [ ] Políticas de seguridad configuradas y aplicadas
- [ ] Registro de auditoría habilitado y dirigido a SIEM
- [ ] Documentación y runbooks completos
- [ ] Generación de evidencia de cumplimiento