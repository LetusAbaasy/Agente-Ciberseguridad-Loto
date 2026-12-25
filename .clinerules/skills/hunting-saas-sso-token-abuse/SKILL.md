---
name: hunting-saas-sso-token-abuse
description: Caza la reutilización de sesiones robadas y tokens OAuth/PRT (T1550.001) correlacionando los campos SessionId/UniqueTokenIdentifier de SigninLogs en Microsoft Entra ID y los eventos sso/session del registro del sistema de Okta para detectar viajes imposibles, reutilización de tokens de actualización y uso de tokens desde ASN anómalos. Úsese al buscar elusión de MFA mediante cookies/tokens robados, investigar alertas de viaje imposible o delimitar movimiento lateral en SaaS tras un phishing.
domain: cybersecurity
subdomain: soc-operations
tags:
- threat-hunting
- sso
- oauth
- token-theft
- pass-the-cookie
- entra-id
- okta
- detection-engineering
nist_csf:
- DE.CM-01
mitre_attack:
- T1550.001
---
# Caza de Abuso de Tokens SSO en SaaS

## Descripción General

Los adversarios eluden cada vez más la MFA no derrotándola, sino robando los artefactos emitidos *después* de una autenticación exitosa: cookies de sesión, tokens de acceso/actualización de OAuth y Primary Refresh Tokens (PRT). Con un token robado, un atacante reproduce la sesión existente ("pass-the-cookie" / repetición de token), heredando el estado autenticado de la víctima en SaaS federados sin volver a solicitar credenciales ni MFA. Tanto el informe M-Trends de Mandiant como los datos de incidentes de Microsoft y Okta destacan el robo de tokens como una técnica dominante de movimiento lateral en la nube, mapeada a MITRE ATT&CK **T1550.001 Use Alternate Authentication Material: Application Access Token**.

La detección se basa en correlacionar la telemetría de identidad en lugar de observar inicios de sesión fallidos. En Microsoft Entra ID, las tablas clave son `SigninLogs` (interactivo), `AADNonInteractiveUserSignInLogs` (donde comúnmente aparecen cookies/tokens de actualización reproducidos) y `AADServicePrincipalSignInLogs`. Entra ahora expone *identificadores vinculables* (`SessionId` y `UniqueTokenIdentifier`) que permiten al cazador unir cada artefacto derivado de un evento raíz de autenticación y detectar una misma sesión utilizada desde múltiples IP, ASN o huellas de dispositivo. En Okta, el registro del sistema contiene eventos `authentication.sso`, `policy.evaluate_sign_on` y `user.session.start` con contexto de `deviceToken`/sesión; el mismo token de sesión apareciendo desde IP o agentes de usuario divergentes es el indicio. Okta Identity Threat Protection (ITP) puede marcar de forma nativa un "presunto secuestro de sesión".

Esta habilidad proporciona una caza basada en hipótesis: establecer la línea base del comportamiento normal de las sesiones y luego buscar viajes imposibles dentro de una sola sesión, reutilización de tokens de actualización, uso de tokens desde infraestructura anómala (ASN de hosting/VPS) y patrones de acceso SaaS inconsistentes con el dispositivo del usuario. Fuente: MITRE ATT&CK T1550.001; documentación de registros de inicio de sesión de Microsoft Entra ID; referencia de Okta System Log; Mandiant M-Trends.

## Cuándo Usar

- Caza de amenazas para elusión de MFA mediante tokens/cookies robados en Entra ID y SaaS
- Investigación de una alerta por viaje imposible, concesión OAuth anómala o reutilización de tokens
- Validación de cobertura de detección para T1550.001 después de un incidente de phishing/AiTM
- Creación de detecciones en Sentinel/Splunk/Okta para reproducción de tokens de sesión
- Caza posterior a incidentes para delimitar el movimiento lateral SaaS desde una identidad comprometida

## Prerrequisitos

- Registros de inicio de sesión de Entra ID fluyendo a un almacén consultable (Microsoft Sentinel / Log Analytics):
  ```bash
  # Confirm the diagnostic settings export SigninLogs + non-interactive logs to a workspace
  az monitor diagnostic-settings list --resource \
    /providers/Microsoft.aadiam/diagnosticSettings -o table
  ```
- Acceso a Okta System Log mediante API o ingestión en SIEM:
  ```bash
  curl -s -H "Authorization: SSWS $OKTA_API_TOKEN" \
    "https://<org>.okta.com/api/v1/logs?filter=eventType eq \"user.session.start\"&since=2026-06-01T00:00:00Z"
  ```
- Una fuente de enriquecimiento de IP (GeoIP + clasificación de ASN/proveedor de hosting)
- Acceso de lectura al SIEM (KQL para Sentinel, SPL para Splunk)
- Python 3.9+ para el script auxiliar (`requests` para la API de Okta)

## Objetivos

- Establecer la línea base del comportamiento normal de sesión por usuario (IP, ASN, dispositivos, aplicaciones SaaS)
- Correlacionar artefactos de inicio de sesión de Entra por `SessionId` / `UniqueTokenIdentifier`
- Detectar una única sesión utilizada desde múltiples IP/ASN (reproducción de tokens)
- Detectar viajes imposibles dentro de una sesión autenticada
- Detectar reutilización de tokens de actualización y concesiones OAuth anómalas
- Buscar en Okta System Log tokens de sesión reutilizados en distintos contextos
- Generar hallazgos e incorporar los patrones confirmados a detecciones permanentes

## Mapeo MITRE ATT&CK

| ID | Nombre | Uso en esta habilidad |
|----|------|-------------------|
| T1550.001 | Use Alternate Authentication Material: Application Access Token | Técnica principal: reproducción de tokens/cookies OAuth robados |
| T1539 | Steal Web Session Cookie | El robo de cookies que precede a la reproducción pass-the-cookie |
| T1528 | Steal Application Access Token | Adquisición de tokens OAuth mediante phishing o consentimiento ilícito |
| T1078.004 | Valid Accounts: Cloud Accounts | Los tokens reproducidos otorgan acceso con cuenta válida a SaaS |
| T1098.001 | Account Manipulation: Additional Cloud Credentials | Persistencia posterior tras el abuso de tokens |

## Flujo de Trabajo

### 1. Correlacionar artefactos de inicio de sesión de Entra por sesión
Una inicios de sesión interactivos, no interactivos y de SP de una sola sesión para ver la cadena completa.
```kusto
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(7d)
| where isnotempty(SessionId)
| summarize IPs=make_set(IPAddress), Apps=make_set(AppDisplayName),
            Locations=make_set(tostring(LocationDetails.countryOrRegion)),
            Count=count() by SessionId, UserPrincipalName
| where array_length(IPs) > 1
```

### 2. Detectar una única sesión usada desde múltiples ASN (reproducción de token)
```kusto
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(24h)
| extend ASN = tostring(parse_json(tostring(NetworkLocationDetails))[0].networkType)
| summarize distinctIPs = dcount(IPAddress),
            ipset = make_set(IPAddress) by SessionId, UserPrincipalName
| where distinctIPs >= 2
```

### 3. Detectar viaje imposible dentro de una sesión autenticada
```kusto
SigninLogs
| where TimeGenerated > ago(7d)
| project TimeGenerated, UserPrincipalName, IPAddress,
          City=tostring(LocationDetails.city),
          Country=tostring(LocationDetails.countryOrRegion), SessionId
| order by UserPrincipalName, TimeGenerated asc
| serialize
| extend prevCountry = prev(Country), prevTime = prev(TimeGenerated),
         prevUser = prev(UserPrincipalName)
| where UserPrincipalName == prevUser and Country != prevCountry
        and datetime_diff('minute', TimeGenerated, prevTime) < 60
```

### 4. Detectar uso de tokens desde infraestructura de hosting/VPS
Los tokens reproducidos se usan con frecuencia desde ASN de centros de datos, a diferencia de los rangos residenciales o corporativos del usuario.
```kusto
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0
| extend asnOrg = tostring(parse_json(tostring(AutonomousSystemNumber)))
| where IPAddress in (toscalar(externaldata(ip:string)["<hosting-asn-iplist>"]))
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress
```

### 5. Buscar concesiones OAuth anómalas / consentimiento ilícito (precursor del robo de tokens)
```kusto
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("Consent to application", "Add OAuth2PermissionGrant",
                          "Add delegated permission grant")
| extend app = tostring(TargetResources[0].displayName)
| project TimeGenerated, InitiatedBy, app, Result
```

### 6. Buscar en el registro del sistema de Okta tokens de sesión reutilizados
Una sola sesión de Okta (`deviceToken`) utilizada desde IP o clientes divergentes indica secuestro.
```bash
curl -s -H "Authorization: SSWS $OKTA_API_TOKEN" \
  "https://<org>.okta.com/api/v1/logs?filter=eventType eq \"policy.evaluate_sign_on\"&since=2026-06-15T00:00:00Z" \
  | jq -r '.[] | [.authenticationContext.externalSessionId, .client.ipAddress, .client.userAgent.rawUserAgent] | @tsv' \
  | sort | uniq -c | sort -rn
```

### 7. Equivalente en Splunk para reutilización de sesiones de Okta
```spl
index=okta eventType="policy.evaluate_sign_on"
| stats dc(client.ipAddress) as ip_count
        values(client.ipAddress) as ips
        values(client.userAgent.rawUserAgent) as agents
        by authenticationContext.externalSessionId actor.alternateId
| where ip_count > 1
```

### 8. Triaje y respuesta
Ante un abuso de tokens confirmado, revoque las sesiones y rote credenciales; luego promueva la caza a una regla.
```bash
# Revoke all refresh tokens / sessions for the user in Entra
az rest --method POST \
  --url "https://graph.microsoft.com/v1.0/users/<userId>/revokeSignInSessions"
```
Consulte `scripts/agent.py` para extraer registros de Okta y marcar automáticamente los tokens de sesión reutilizados.

## Herramientas y Recursos

| Recurso | Propósito | Enlace |
|---------|-----------|--------|
| MITRE ATT&CK T1550.001 | Referencia de la técnica | https://attack.mitre.org/techniques/T1550/001/ |
| Esquema de registros de inicio de sesión de Entra | Referencia de campos de caza KQL | https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-azure-monitor-sign-ins-log-schema |
| Repositorio de caza Azure-Sentinel | Detecciones KQL comunitarias | https://github.com/Azure/Azure-Sentinel |
| Okta System Log API | Fuente de eventos de caza | https://developer.okta.com/docs/reference/api/system-log/ |
| Mandiant M-Trends | Panorama de amenazas de robo de tokens | https://www.mandiant.com/m-trends |
| AzureAD-Attack-Defense | Guía de detección de reproducción de PRT/tokens | https://github.com/Cloud-Architekt/AzureAD-Attack-Defense |

## Controles Preventivos a Recomendar

La detección debe combinarse con controles que reduzcan drásticamente la utilidad de los tokens robados:

- **"Token protection" de Acceso Condicional de Entra** vincula la sesión de inicio de sesión al
  dispositivo, de modo que una cookie o PRT exfiltrado no pueda reproducirse fuera de él.
- **Continuous Access Evaluation (CAE)** revoca el acceso casi en tiempo real ante eventos de
  riesgo en lugar de esperar a que el token expire.
- **MFA resistente al phishing (FIDO2/passkeys)** bloquea el phishing con proxy AiTM que
  recolecta tokens desde el principio.
- **Tiempos de vida cortos de token + rotación de tokens de actualización** reducen la ventana de reproducción y convierten
  la reutilización del token de actualización en una señal inequívoca de compromiso.
- **Okta Identity Threat Protection (ITP)** marca de forma nativa el presunto secuestro de sesión.

## Ajuste de Falsos Positivos

| Causa benigna | Ajuste |
|---------------|--------|
| Salida de VPN/proxy corporativo (muchos usuarios, pocas IP) | Incluir en lista blanca las IP/ASN de salida conocidos |
| Rotación de IP de operador móvil | Ampliar los umbrales de tiempo y distancia de viaje imposible |
| Usuarios legítimos con múltiples dispositivos | Correlacionar ID de dispositivo, no solo direcciones IP |
| Llamadas backend/API dentro de una sesión | Excluir las entidades de servicio esperadas |

## Indicadores Clave

| Indicador | Señal |
|-----------|-------|
| Un mismo `SessionId` en múltiples IP/ASN | Reproducción de token/cookie |
| Inicio de sesión no interactivo desde nueva IP de centro de datos | Token de actualización reproducido |
| Viaje imposible en < 1h | Uso concurrente de sesión |
| Reutilización de token de actualización tras rotación | Señal fuerte de compromiso |
| Nuevo consentimiento OAuth a una aplicación desconocida | Robo de token por consentimiento ilícito |
| Token de sesión de Okta desde user-agents divergentes | Secuestro de sesión |

## Criterios de Validación

- [ ] `SigninLogs` y `AADNonInteractiveUserSignInLogs` de Entra consultables
- [ ] Okta System Log accesible vía API o SIEM
- [ ] La correlación por sesión con `SessionId` produce resultados
- [ ] Consulta de sesión única con múltiples IP / múltiples ASN implementada
- [ ] Consulta de viaje imposible dentro de una sesión implementada
- [ ] Caza de consentimiento OAuth anómalo implementada
- [ ] Caza de tokens de sesión reutilizados en Okta implementada
- [ ] Hallazgos confirmados clasificados y sesiones revocadas
- [ ] Consultas efectivas promovidas a reglas de detección permanentes
- [ ] Línea base de falsos positivos (salida VPN/proxy) documentada
