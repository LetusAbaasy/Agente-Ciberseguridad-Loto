---
name: deteccion-de-compromiso-de-cuentas-de-correo
description: Detecta cuentas de correo electrónico de O365 y Google Workspace comprometidas analizando los registros de auditoría unificados (Unified Audit Logs) y los registros de inicio de sesión de Azure AD en busca de viajes imposibles, creación/eliminación de reglas de bandeja de entrada (Set-InboxRule, New-InboxRule), reglas de reenvío externo y acceso inusual a la API de Microsoft Graph o uso de tokens OAuth. Úsese al investigar sospechas de compromiso de correo empresarial (BEC), toma de control de cuentas o persistencia en buzones mediante reglas maliciosas.
domain: ciberseguridad
subdomain: respuesta-a-incidentes
tags:
- compromiso-de-correo
- office365
- microsoft-graph
- bec
- reglas-de-bandeja
- analisis-de-inicios-de-sesion
- toma-de-control-de-cuentas
mitre_attack:
- T1486
- T1490
- T1070
- T1078
- T1566
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---
# Detección de compromiso de cuentas de correo

## Descripción general

El compromiso de cuentas de correo electrónico (EAC) es un vector de ataque frecuente en el que los adversarios obtienen acceso no autorizado a buzones para exfiltrar datos confidenciales, ejecutar fraudes de correo empresarial (BEC) o establecer persistencia manipulando reglas de la bandeja de entrada. Los atacantes suelen crear reglas de reenvío para desviar correos, eliminar reglas para ocultar evidencias o utilizar tokens OAuth para acceso persistente. La detección se basa en el análisis de los Unified Audit Logs de Microsoft 365, los registros de inicio de sesión de Azure AD en busca de viajes imposibles o ubicaciones sospechosas, eventos de creación de reglas (`Set-InboxRule`, `New-InboxRule`) y patrones de acceso a la API de Microsoft Graph. Entre los indicadores clave se incluyen reglas de reenvío a direcciones externas, reglas que eliminan o mueven mensajes que coinciden con palabras clave como "invoice" o "payment" e inicios de sesión desde agentes de usuario inusuales como `python-requests`.


## Cuándo usarlo

- Al investigar incidentes de seguridad que requieran detectar compromiso de cuentas de correo electrónico
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Microsoft 365 con registro de auditoría unificado (Unified Audit Logging) habilitado
- Azure AD P1/P2 para las APIs de detección de riesgos
- Python 3.9+ con las bibliotecas `requests` y `msal`
- Registro de aplicación de Microsoft Graph API con permisos `Mail.Read` y `AuditLog.Read.All`
- Comprensión de los flujos de credenciales de cliente OAuth2

## Pasos

1. Exporte los registros de auditoría o conéctese a Microsoft Graph API utilizando autenticación MSAL
2. Consulte las reglas de bandeja de entrada de todos los buzones monitoreados mediante `/users/{id}/mailFolders/inbox/messageRules`
3. Analice las reglas en busca de reenvío externo (`ForwardTo`, `RedirectTo` a direcciones externas)
4. Detecte patrones de reglas sospechosas: reglas de eliminación o reglas por coincidencia de palabras clave orientadas a términos financieros
5. Consulte los registros de inicio de sesión mediante `/auditLogs/signIns` para detectar ubicaciones inusuales y viajes imposibles
6. Verifique cadenas de User-Agent sospechosas (`python-requests`, PowerShell, `curl`)
7. Identifique concesiones de consentimiento de aplicaciones OAuth para aplicaciones de terceros sospechosas
8. Correlacione los hallazgos entre usuarios para detectar compromisos a nivel de campaña
9. Genere un informe de indicadores de compromiso con puntuaciones de gravedad

## Salida esperada

Un informe en JSON que enumere las cuentas comprometidas o sospechosas, las reglas maliciosas de bandeja de entrada detectadas, los eventos de viaje imposible, las concesiones de OAuth sospechosas y las acciones de contención recomendadas con clasificaciones de gravedad.
