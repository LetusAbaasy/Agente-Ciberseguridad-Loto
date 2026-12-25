---
name: implementando-estacion-de-acceso-privilegiado
description: Diseña e implementa estaciones de trabajo de acceso privilegiado (PAW) utilizando el
  modelo de administración por niveles, con endurecimiento del dispositivo, aplicación de cumplimiento
  mediante Microsoft Intune o directiva de grupo, aprovisionamiento de acceso justo a tiempo (JIT) e
  integración con plataformas PAM como CyberArk o BeyondTrust. Úsalo al endurecer endpoints de administradores,
  diseñar un modelo de administración por niveles o asegurar operaciones administrativas privilegiadas.
domain: cybersecurity
subdomain: identity-and-access-management
tags:
- privileged-access
- PAW
- zero-trust
- device-hardening
- CyberArk
- BeyondTrust
- just-in-time-access
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
mitre_attack:
- T1078
- T1190
- T1059
---

# Implementación de estación de trabajo de acceso privilegiado (PAW)

## Descripción general

Una estación de trabajo de acceso privilegiado (PAW) es un dispositivo endurecido dedicado a realizar tareas administrativas sensibles. Esta habilidad cubre el diseño de PAW mediante el modelo de administración por niveles, la aplicación de cumplimiento de dispositivos con Microsoft Intune o directiva de grupo (GPO), el aprovisionamiento de acceso justo a tiempo (JIT) y la integración con plataformas de gestión de acceso privilegiado (PAM) como CyberArk y BeyondTrust.


## Cuándo utilizarlo

- Al implementar o configurar capacidades de estaciones de acceso privilegiado en tu entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Windows 10/11 Enterprise con seguridad basada en virtualización (VBS)
- Microsoft Intune o Active Directory Group Policy
- CyberArk Privileged Access Security o BeyondTrust Password Safe (opcional)
- Python 3.9+ con `requests`, `subprocess` y `json`
- Acceso administrativo a los endpoints objetivo

## Pasos

1. Audita los patrones actuales de acceso privilegiado e identifica activos de Nivel 0, 1 y 2
2. Configura líneas base de endurecimiento de dispositivos (AppLocker, Credential Guard, Device Guard)
3. Aplica políticas de cumplimiento mediante Intune o GPO
4. Implementa acceso justo a tiempo (JIT) con pertenencia temporal a grupos administrativos
5. Integra con CyberArk o BeyondTrust para resguardo de credenciales
6. Valida la configuración PAW frente a CIS y las guías PAW de Microsoft
7. Supervisa las sesiones privilegiadas y genera informes de cumplimiento

## Salida esperada

- Informe JSON con el estado de cumplimiento de dispositivos, comprobaciones de endurecimiento, ventanas de acceso JIT y verificación de integración con PAM
- Puntuación de riesgo por estación de trabajo con recomendaciones de remediación