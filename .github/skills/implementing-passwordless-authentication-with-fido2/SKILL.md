---
name: implementacion-de-autenticacion-sin-contrasena-con-fido2
description: Despliega autenticación sin contraseña FIDO2/WebAuthn usando llaves de seguridad
  y autenticadores de plataforma, abarcando la integración de la API WebAuthn, configuración
  del servidor FIDO2, registro de passkeys, autenticación biométrica y migración desde sistemas
  basados en contraseñas alineado con NIST SP 800-63B AAL3. Usar al implementar inicio de sesión
  con passkeys, configurar un servidor FIDO2/WebAuthn o reemplazar contraseñas por autenticación
  resistente al phishing.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identidad
- control-de-acceso
- autenticacion
- fido2
- webauthn
- sin-contrasena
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
---
# Implementación de autenticación sin contraseña con FIDO2

## Descripción general
Despliegue autenticación sin contraseña FIDO2/WebAuthn utilizando llaves de seguridad y autenticadores de plataforma. Abarca la integración de la API WebAuthn, la configuración del servidor FIDO2, el registro de passkeys, la autenticación biométrica y la migración desde sistemas basados en contraseñas alineado con NIST SP 800-63B AAL3.

## Cuándo usarlo

- Al implementar o configurar capacidades de autenticación sin contraseña con FIDO2 en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Requisitos previos

- Familiaridad con los conceptos y herramientas de gestión de identidades y acceso
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias obligatorias instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Objetivos
- Implementar una capacidad integral de autenticación sin contraseña con FIDO2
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
