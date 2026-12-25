---
name: implementing-passwordless-authentication-with-fido2
description: Implementa autenticación sin contraseña FIDO2/WebAuthn mediante claves de seguridad y autenticadores de plataforma, incluida la integración con la API de WebAuthn, la configuración del servidor FIDO2, el registro de passkeys, la autenticación biométrica y la migración desde sistemas basados en contraseñas, alineada con NIST SP 800-63B AAL3. Úsalo al implementar inicio de sesión con passkeys, configurar un servidor FIDO2/WebAuthn o sustituir contraseñas por autenticación resistente al phishing.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identity
- access-control
- authentication
- fido2
- webauthn
- passwordless
atlas_techniques:
- AML.T0051
- AML.T0054
- AML.T0056
nist_ai_rmf:
- MEASURE-2.7
- MEASURE-2.5
- GOVERN-6.1
- MAP-5.1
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
language: es
---
# Implementación de autenticación sin contraseña con FIDO2

## Descripción general
Implementa autenticación sin contraseña FIDO2/WebAuthn mediante claves de seguridad y autenticadores de plataforma. Abarca la integración con la API de WebAuthn, la configuración del servidor FIDO2, el registro de passkeys, la autenticación biométrica y la migración desde sistemas basados en contraseñas, alineada con NIST SP 800-63B AAL3.

## Cuándo utilizarlo

- Al implementar o configurar capacidades de autenticación sin contraseña con FIDO2 en tu entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este ámbito
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de gestión de identidades y accesos
- Acceso a un entorno de prueba o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias necesarias instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos
- Implementar una capacidad integral de autenticación sin contraseña con FIDO2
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
