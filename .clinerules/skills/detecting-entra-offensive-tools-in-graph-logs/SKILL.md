---
name: deteccion-de-herramientas-ofensivas-de-entra-en-registros-graph
description: Analiza AADGraphActivityLogs y MicrosoftGraphActivityLogs en Microsoft Sentinel/Log Analytics usando KQL para identificar herramientas ofensivas de enumeración de Entra ID como ROADtools, AADInternals y AzureHound, incluyendo firmas de User-Agent, barridos de endpoints de roadrecon y correlación de inicios de sesión. Úsese al investigar actividad sospechosa en Microsoft Graph API, reconocimiento de Entra ID o al crear reglas de análisis en Sentinel para detectar estas herramientas.
domain: ciberseguridad
subdomain: operaciones-soc
tags:
- caza-de-amenazas
- entra-id
- microsoft-graph
- kql
- sentinel
- roadtools
- aadinternals
- ingenieria-de-deteccion
nist_csf:
- DE.CM-09
mitre_attack:
- T1078.004
---
# Detección de herramientas ofensivas de Entra en registros Graph

## Descripción general

Durante casi una década, la API heredada de **Azure AD Graph** (`graph.windows.net`) fue un punto ciego para los defensores: las solicitudes no generaban ningún registro de actividad de primer nivel, por lo que herramientas como ROADtools (`roadrecon`) y AADInternals —que dependen en gran medida de AAD Graph— podían enumerar un inquilino (tenant) completo dejando muy poco rastro. Eso cambió cuando Microsoft lanzó **AADGraphActivityLogs** (disponibilidad general en 2026), la contraparte del ya disponible **MicrosoftGraphActivityLogs** (`graph.microsoft.com`). Juntas, estas dos tablas brindan a los SOC visibilidad a nivel de solicitud sobre el tráfico de la API de directorio: la identidad del llamante, la aplicación, la IP de origen, el método HTTP, la URI de solicitud y, de forma crucial, el **User-Agent**.

Esta habilidad es el complemento defensivo de las herramientas ofensivas para Entra. Busca en ambas tablas de actividad de Graph las huellas conductuales y de cadenas de texto que dejan dichas herramientas. Muchos operadores olvidan falsificar el User-Agent, por lo que ROADtools (construido sobre `aiohttp` de Python) emite un User-Agent como `Python/3.12 aiohttp/3.10.4`, y AADInternals frecuentemente deja `AADInternals` o cadenas de biblioteca en el agente. Incluso cuando el agente es falsificado, las herramientas se delatan a través de un patrón característico de **barrido de endpoints**: `roadrecon gather` extrae `users`, `groups`, `applications`, `serviceprincipals`, `devices`, `directoryroles`, `roledefinitions`, `oauth2permissiongrants` y más dentro de una ventana de tiempo reducida, una firma que sobrevive a la suplantación de encabezados.

La actividad detectada se mapea a MITRE ATT&CK **T1078.004 – Valid Accounts: Cloud Accounts**: un adversario que utiliza credenciales en la nube legítimas (a menudo obtenidas mediante phishing o robo de tokens) para enumerar y operar contra el inquilino a través de las APIs de Graph. Estas detecciones permiten tanto descubrir intrusiones activas como validar que las técnicas ofensivas de las habilidades complementarias de red team son observables.

## Cuándo usarlo

- Al crear o ajustar detecciones para Microsoft Sentinel / Log Analytics que cubran Entra ID
- En la búsqueda de amenazas tras sospecha de robo de credenciales, phishing de código de dispositivo o abuso de consentimiento OAuth
- En ejercicios de purple team para validar que la actividad de ROADtools/AADInternals/AzureHound sea detectable
- Al investigar una alerta y necesitar correlacionar llamadas a la API de Graph con un inicio de sesión o sesión
- Al cerrar la brecha de visibilidad de Azure AD Graph heredado tras habilitar AADGraphActivityLogs

## Requisitos previos

- Un espacio de trabajo de Microsoft Sentinel (o Log Analytics) que ingiera:
  - **MicrosoftGraphActivityLogs** (configuración de diagnóstico en Microsoft Entra ID -> graph.microsoft.com)
  - **AADGraphActivityLogs** (configuración de diagnóstico en Microsoft Entra ID -> Azure AD Graph heredado)
- `SigninLogs` y `AADNonInteractiveUserSignInLogs` para correlación
- Rol RBAC de Microsoft Sentinel Reader/Responder (o Log Analytics Reader) para ejecutar KQL
- Familiaridad con Kusto Query Language (KQL)
- Habilitar la configuración de diagnóstico (Azure Portal -> Microsoft Entra ID -> Diagnostic settings -> enviar `MicrosoftGraphActivityLogs` y `AADGraphActivityLogs` a su espacio de trabajo), o mediante CLI:
  ```bash
  az monitor diagnostic-settings create \
    --name "entra-graph-logs" \
    --resource "/providers/microsoft.aadiam/diagnosticSettings" \
    --logs '[{"category":"MicrosoftGraphActivityLogs","enabled":true},{"category":"AADGraphActivityLogs","enabled":true}]' \
    --workspace "<log-analytics-workspace-id>"
  ```

## Objetivos

- Confirmar que ambas tablas de actividad de Graph estén fluyendo al espacio de trabajo
- Detectar huellas de cadena de User-Agent de ROADtools, AADInternals y AzureHound
- Detectar la huella conductual de barrido de endpoints que sobrevive a la suplantación de User-Agent
- Correlacionar la actividad sospechosa de Graph con un inicio de sesión/sesión y una identidad de origen
- Operacionalizar las mejores consultas como reglas de análisis programadas

## Mapeo MITRE ATT&CK

| ID | Técnica | Aplicación en esta habilidad |
|----|---------|------------------------------|
| T1078.004 | Valid Accounts: Cloud Accounts | Detección de adversarios que utilizan credenciales/tokens válidos en la nube para enumerar el inquilino mediante las APIs de Microsoft Graph y Azure AD Graph heredado |

Técnicas relacionadas descubiertas mediante estas búsquedas: **T1087.004** Account Discovery: Cloud Account, **T1069.003** Permission Groups Discovery: Cloud Groups, **T1526** Cloud Service Discovery.

## Flujo de trabajo

### Paso 1: Confirmar que ambas tablas estén ingiriendo datos
Antes de buscar, verifique que los datos existan e inspeccione los campos del esquema sobre los que pivotará.

```kusto
union withsource=Tbl MicrosoftGraphActivityLogs, AADGraphActivityLogs
| where TimeGenerated > ago(1d)
| summarize Records=count(), LastSeen=max(TimeGenerated) by Tbl
```

### Paso 2: Buscar huellas de User-Agent (ROADtools / aiohttp)
ROADtools utiliza `aiohttp`; una ejecución sin suplantación muestra `python` + `aiohttp` en el User-Agent.

```kusto
AADGraphActivityLogs
| where TimeGenerated > ago(7d)
| where RequestMethod == "GET"
| where UserAgent contains "python" and UserAgent contains "aiohttp"
| summarize RequestCount = count() by CallerIpAddress, AppId, UserAgent, UserId
| sort by RequestCount desc
```

### Paso 3: Buscar agentes de AADInternals y AzureHound
AADInternals deja cadenas de herramientas/bibliotecas; el cliente HTTP en Go de AzureHound y las herramientas de BloodHound tienen agentes distintivos.

```kusto
union MicrosoftGraphActivityLogs, AADGraphActivityLogs
| where TimeGenerated > ago(7d)
| where UserAgent has_any ("AADInternals", "aad-internals", "azurehound",
                           "BloodHound", "python-requests", "Go-http-client")
| project TimeGenerated, UserAgent, CallerIpAddress, AppId, UserId, RequestUri
| sort by TimeGenerated desc
```

### Paso 4: Búsqueda conductual — el barrido de endpoints de roadrecon (resistente a suplantación)
Incluso con un agente falsificado, `roadrecon gather` consulta un conjunto reconocible de recursos de directorio en una ventana corta. Agrupe por usuario y 5 minutos; alerte cuando una sola identidad alcance todo el barrido.

```kusto
AADGraphActivityLogs
| where TimeGenerated > ago(1d)
| where RequestMethod == "GET"
| extend TopLevelResource = tolower(tostring(split(split(RequestUri, "?")[0], "/")[3]))
| summarize
    TopLevelResources = make_set(TopLevelResource),
    AppIds = make_set(AppId),
    CallerIPs = make_set(CallerIpAddress),
    UserAgents = make_set(UserAgent),
    StartTime = min(TimeGenerated),
    EndTime = max(TimeGenerated)
    by UserId, bin(TimeGenerated, 5m)
| where TopLevelResources has_all ("users", "tenantdetails", "groups", "applications",
    "serviceprincipals", "devices", "directoryroles", "roledefinitions", "contacts",
    "oauth2permissiongrants", "authorizationpolicy")
| project StartTime, EndTime, UserId, AppIds, CallerIPs, UserAgents
```

### Paso 5: Valores atípicos de enumeración de alto volumen
Detecte herramientas que simplemente realizan muchas más lecturas de directorio que un humano en una ventana corta.

```kusto
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1d)
| where RequestMethod == "GET"
| where RequestUri has_any ("/users", "/groups", "/servicePrincipals", "/applications",
                            "/directoryRoles", "/roleManagement")
| summarize Reads=count(), Resources=dcount(RequestUri) by UserId, AppId, CallerIpAddress, bin(TimeGenerated, 10m)
| where Reads > 200
| sort by Reads desc
```

### Paso 6: Correlacionar la actividad de Graph con el inicio de sesión de origen
Pivote un llamante sospechoso de Graph hacia el inicio de sesión para recuperar el dispositivo, la ubicación, MFA y el resultado de acceso condicional. Tenga en cuenta que `SignInActivityId` en AADGraphActivityLogs puede incluir relleno `==` frente a `SigninLogs.UniqueTokenIdentifier`.

```kusto
AADGraphActivityLogs
| where TimeGenerated > ago(1d)
| where UserAgent contains "aiohttp"
| extend TokenId = trim_end("=", tostring(SignInActivityId))
| join kind=leftouter (
    SigninLogs
    | extend TokenId = tostring(UniqueTokenIdentifier)
    | project TokenId, UserPrincipalName, IPAddress, AppDisplayName, ConditionalAccessStatus, DeviceDetail
) on TokenId
| project TimeGenerated, UserId, UserPrincipalName, CallerIpAddress, IPAddress,
          AppDisplayName, ConditionalAccessStatus, UserAgent
```

### Paso 7: Operacionalizar como reglas de análisis
Promueva las consultas de mayor fidelidad (Pasos 2-4) a reglas de análisis programadas. Establezca un período/frecuencia de consulta (p. ej., ejecutar cada 1 h sobre 1 d), mapee la regla a T1078.004 y configure mapeos de entidades (Account = UserId, IP = CallerIpAddress, Host/App = AppId) para que los incidentes se enriquezcan automáticamente. Excluya mediante una lista de vigilancia (watchlist) los App IDs de automatización/entidades de servicio conocidos y las IPs de escáneres aprobados antes de habilitarlas.

## Herramientas y recursos

| Recurso | Propósito | Fuente |
|---------|-----------|--------|
| Referencia de AADGraphActivityLogs | Esquema y significado de campos | https://learn.microsoft.com/entra/identity/monitoring-health/concept-aad-graph-activity-logs |
| MicrosoftGraphActivityLogs | Esquema de actividad de Graph API | https://learn.microsoft.com/graph/microsoft-graph-activity-logs-overview |
| Artículo de Invictus-IR | Consultas de búsqueda de AADGraphActivityLogs | https://www.invictus-ir.com/news/the-missing-link-aadgraphactivitylogs-finally-arrives |
| Análisis de Cloudbrothers | Huellas conductuales de ROADtools | https://cloudbrothers.info/en/aadgraphactivitylogs/ |
| ROADtools | La herramienta ofensiva detectada | https://github.com/dirkjanm/ROADtools |
| MITRE T1078.004 | Valid Accounts: Cloud Accounts | https://attack.mitre.org/techniques/T1078/004/ |

## Referencia de huellas de detección

| Herramienta | Huella principal | Tabla |
|-------------|------------------|-------|
| ROADtools (roadrecon) | UA `python` + `aiohttp`; barrido completo de endpoints de directorio en 5 min | AADGraphActivityLogs |
| AADInternals | Cadenas `AADInternals` / herramientas en UA; lecturas de AAD Graph | AADGraphActivityLogs |
| AzureHound | UA de cliente HTTP Go; enumeración amplia de MS Graph | MicrosoftGraphActivityLogs |
| Reconocimiento genérico | Alto volumen de GET en users/groups/apps/SPs en ventana corta | ambas |

## Criterios de validación

- [ ] Se confirmó que tanto `MicrosoftGraphActivityLogs` como `AADGraphActivityLogs` ingieren datos
- [ ] Se ejecutó la búsqueda de huellas de User-Agent para ROADtools/aiohttp
- [ ] Se ejecutó la búsqueda de agentes de AADInternals/AzureHound
- [ ] Se ejecutó y ajustó la búsqueda conductual de barrido de endpoints para falsos positivos
- [ ] Se ejecutó la consulta de valores atípicos de enumeración de alto volumen
- [ ] Al menos un hallazgo se correlacionó con un inicio de sesión/sesión e identidad de origen
- [ ] Las mejores consultas se promovieron a reglas de análisis programadas con mapeo T1078.004 y mapeo de entidades
- [ ] Las entidades de servicio/IPs conocidas y legítimas se excluyeron mediante una watchlist para controlar falsos positivos
