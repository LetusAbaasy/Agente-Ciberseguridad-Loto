---
name: deteccion-de-consentimiento-sospechoso-de-aplicaciones-oauth
description: Detecta concesiones de consentimiento riesgosas para aplicaciones OAuth en Azure AD / Microsoft Entra ID usando Microsoft Graph API, registros de auditoría y análisis de permisos para identificar ataques de concesión ilícita de consentimiento.
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- OAuth
- Azure-AD
- Entra-ID
- Microsoft-Graph
- consentimiento-ilicito
- seguridad-en-la-nube
- permisos-de-aplicacion
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1528
- T1550.001
- T1098.001
- T1566.002
---

# Detección de Consentimiento Sospechoso de Aplicaciones OAuth

## Visión General

Los ataques de concesión ilícita de consentimiento engañan a los usuarios para otorgar permisos excesivos a aplicaciones OAuth maliciosas en Azure AD / Microsoft Entra ID. Esta habilidad utiliza Microsoft Graph API para enumerar concesiones de permisos OAuth2, analizar permisos de aplicación en busca de alcances demasiado amplios, revisar los registros de auditoría del directorio buscando eventos de consentimiento y marcar aplicaciones de alto riesgo según el estado de verificación del publicador y el alcance de los permisos.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar consentimientos sospechosos de aplicaciones OAuth
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Tenant de Azure AD / Entra ID con rol Global Reader o Security Reader
- Acceso a Microsoft Graph API con `Application.Read.All`, `AuditLog.Read.All`, `Directory.Read.All`
- Python 3.9+ con `msal`, `requests`
- Registro de aplicación con secreto de cliente o certificado para autenticación

## Pasos

1. Autenticarse en Microsoft Graph usando el flujo de credenciales de cliente MSAL
2. Enumerar todas las concesiones de permisos OAuth2 mediante `/oauth2PermissionGrants`
3. Listar principales de servicio y sus permisos de aplicación asignados
4. Consultar registros de auditoría del directorio buscando eventos `Consent to application`
5. Marcar aplicaciones con alcances de alto riesgo (`Mail.Read`, `Files.ReadWrite.All`, etc.)
6. Verificar el estado de verificación del publicador para cada aplicación
7. Generar informe de riesgo con recomendaciones de remediación

## Salida Esperada

- Informe JSON listando todas las aplicaciones OAuth con permisos otorgados, puntuaciones de riesgo, publicadores no verificados y patrones de consentimiento sospechosos
- Pista de auditoría de eventos de concesión de consentimiento con detalles de usuario e IP
