---
name: analizando-registros-de-auditoría-de-office365-para-compromiso
description: Analizar registros de auditoría unificados de Office 365 mediante la API Microsoft Graph para detectar la creación de reglas de reenvío de correo, delegaciones de buzón, concesiones sospechosas de aplicaciones OAuth y otros indicadores de compromiso de cuenta.
domain: cybersecurity
subdomain: cloud-security
tags:
- Office365
- Microsoft-Graph
- audit-logs
- email-compromise
- inbox-rules
- OAuth
- BEC
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1114.002
- T1098.002
- T1556.006
- T1078.004
---
# Analizando registros de auditoría de Office 365 para compromiso

## Descripción general

Los ataques de Business Email Compromise (BEC) a menudo dejan huellas en los registros de auditoría de Office 365: creación sospechosa de reglas de buzón, reenvío de correo a direcciones externas, cambios en delegaciones de buzón y concesiones no autorizadas de aplicaciones OAuth. Esta habilidad utiliza la API Microsoft Graph para consultar los registros unificados de auditoría, enumerar reglas de buzón en múltiples carpetas de correo, detectar configuraciones de reenvío y identificar indicadores de compromiso de cuenta.

## Cuándo usarlo

- Cuando se investigan incidentes de seguridad que requieren el análisis de registros de auditoría de Office 365 para compromiso
- Cuando se construyen reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas de SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando se valida la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Registro de aplicación en Azure AD con `AuditLog.Read.All`, `MailboxSettings.Read`, `Mail.Read` (permisos de aplicación)
- Python 3.9+ con `msal`,
`requests`
- Cliente secreto o certificado para autenticación
- Rol Global Reader o Security Reader

## Pasos

1. Autenticar en Microsoft Graph mediante el flujo de credenciales del cliente MSAL
2. Consultar los registros unificados de auditoría para operaciones sospechosas (Set-Mailbox, New-InboxRule)
3. Enumerar reglas de buzón en múltiples carpetas de correo y marcar reglas de reenvío
4. Detectar cambios en delegaciones de buzón (Add-MailboxPermission)
5. Identificar concesiones de OAuth a aplicaciones sospechosas
6. Comprobar patrones sospechosos de inicio de sesión en los registros de auditoría
7. Generar un informe de indicadores de compromiso con cronología

## Salida esperada

- Informe JSON que lista reglas de reenvío, cambios de delegación, concesiones OAuth y eventos de auditoría sospechosos con puntuaciones de riesgo
- Cronología de indicadores de compromiso con carpetas de correo afectadas