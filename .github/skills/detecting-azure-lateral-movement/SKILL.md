---
name: detectando-movimiento-lateral-en-azure
description: Detectar movimiento lateral en entornos de Azure AD/Entra ID utilizando registros de auditoría del Microsoft Graph API, consultas de caza de amenazas en Azure Sentinel con KQL y correlación de anomalías de inicio de sesión para identificar escalada de privilegios, robo de tokens y pivoteo intertenant.
domain: cybersecurity
subdomain: cloud-security
tags:
- azure
- entra-id
- movimiento-lateral
- sentinel
- kql
- graph-api
- cloud-security
- threat-hunting
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1550.001
- T1021.007
- T1098.003
- T1528
---

# Detectando Movimiento Lateral en Azure

## Visión General

El movimiento lateral en Azure AD/Entra ID difiere de los entornos on-premises. Los atacantes pivotean a través de concesiones de consentimiento de aplicaciones OAuth, abuso de service principals, políticas de acceso intertenant y tokens de refresco robados, en lugar de conexiones SMB/RDP. La detección requiere correlacionar registros de auditoría del Microsoft Graph API, logs de inicio de sesión de Azure AD y eventos de riesgo de Entra ID utilizando consultas KQL en Microsoft Sentinel. Esta habilidad cubre la construcción de análisis de detección para técnicas comunes de movimiento lateral en Azure, incluyendo impersonación de aplicaciones, abuso de delegación de correo electrónico y bypasses de políticas de acceso condicional.

## Cuándo Usar

- Cuando se investigan incidentes de seguridad que requieren detectar movimiento lateral en Azure
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas SOC necesitan procedimientos estructurados para este tipo de análisis
- Para validar la cobertura de monitoreo de seguridad relacionada con técnicas de ataque

## Requisitos Previos

- Suscripción a Azure con espacio de trabajo configurado en Microsoft Sentinel
- Licencia Azure AD P2 o Entra ID P2 para detección basada en riesgo de inicio de sesión
- Permisos del Microsoft Graph API: AuditLog.Read.All, Directory.Read.All, SecurityEvents.Read.All
- Espacio de trabajo de Log Analytics que ingrese AuditLogs, SigninLogs y AADServicePrincipalSignInLogs
- Familiaridad con KQL (Kusto Query Language)

## Pasos

### Paso 1: Configurar Ingestión de Logs

Habilitar configuraciones diagnósticas para transmitir logs de Azure AD a Log Analytics:
- Logs de inicio de sesión (interactivo y no interactivo)
- Registros de auditoría (cambios en directorio, concesiones de aplicaciones)
- Logs de inicio de sesión de service principals
- Logs de provisionamiento
- Usuarios riesgosos y detecciones de riesgo

### Paso 2: Construir Consultas de Detección

Crear reglas analíticas KQL en Sentinel para:
- Añadidos inusuales de credenciales de service principal
- Concesiones de consentimiento a aplicaciones OAuth desconocidas
- Inicios de sesión intertenant desde nuevos tenants
- Reproducción de tokens desde combinaciones diferentes de IP/user-agent
- Cambios en delegación de correo (FullAccess, SendAs)

### Paso 3: Correlacionar Eventos

Cadenear múltiples indicadores de baja confianza en detecciones de alto nivel de movimiento lateral al correlacionar anomalías de inicio de sesión con cambios en directorio dentro de ventanas temporales.

### Paso 4: Automatizar Respuesta

Crear playbooks de Sentinel (Logic Apps) para revocar automáticamente concesiones OAuth sospechosas, deshabilitar service principals comprometidos y aplicar autenticación escalonada.