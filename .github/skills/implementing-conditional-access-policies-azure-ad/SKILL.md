---
name: implementing-conditional-access-policies-azure-ad
description: Configura políticas de Acceso Condicional en Microsoft Entra ID (Azure AD)
  para control de acceso Zero Trust, cubriendo diseño de políticas basadas en señales,
  requisitos de cumplimiento de dispositivos, autenticación basada en riesgos, ubicaciones
  nombradas y controles de sesión alineados con NIST SP 1800-35. Usar al desplegar o
  endurecer políticas de acceso condicional, construir una arquitectura de seguridad
  Zero Trust en Entra ID o prepararse para una evaluación de seguridad de controles
  de acceso en Azure AD.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identity
- access-control
- azure-ad
- entra-id
- conditional-access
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
---
# Implementar Políticas de Acceso Condicional en Azure AD

## Descripción General
Configura políticas de Acceso Condicional en Microsoft Entra ID (Azure AD) para control de acceso Zero Trust. Cubre diseño de políticas basadas en señales, requisitos de cumplimiento de dispositivos, autenticación basada en riesgos, ubicaciones nombradas, controles de sesión e integración con la arquitectura Zero Trust NIST SP 1800-35.


## Cuándo Usar

- Al desplegar o configurar capacidades de políticas de acceso condicional en Azure AD en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Familiaridad con conceptos y herramientas de gestión de identidad y acceso
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización apropiada para cualquier actividad de prueba

## Objetivos
- Implementar una capacidad integral de políticas de acceso condicional en Azure AD
- Establecer procesos automatizados de descubrimiento y monitoreo
- Integrar con herramientas empresariales de IAM y seguridad
- Generar documentación e informes listos para cumplimiento
- Alinear con los requisitos de control de acceso de NIST 800-53

## Controles de Seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Gestión de Cuentas | AC-2 | Gestión del ciclo de vida |
| Aplicación de Acceso | AC-3 | Control de acceso basado en políticas |
| Menor Privilegio | AC-6 | Permisos mínimos necesarios |
| Registro de Auditoría | AU-3 | Eventos de autenticación y acceso |
| Identificación | IA-2 | Identificación de usuarios y servicios |

## Verificación
- [ ] Implementación probada en entorno de no producción
- [ ] Políticas de seguridad configuradas y aplicadas
- [ ] Registro de auditoría habilitado y reenviando al SIEM
- [ ] Documentación y guías operativas (runbooks) completas
- [ ] Evidencia de cumplimiento generada