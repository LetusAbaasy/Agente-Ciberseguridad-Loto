---
name: building-cloud-siem-with-sentinel
description: Despliega Microsoft Sentinel como SIEM/SOAR nativo en la nube al configurar conectores multi-cloud (AWS, Azure, GCP), escribir consultas de detección y hunting en KQL, y construir flujos de trabajo automatizados de respuesta manual. Usa cuando se establece un centro centralizado de operaciones de seguridad para entornos multi-cloud, se migra desde plataformas SIEM legadas, o se realiza hunting a gran escala de amenazas (petabytes); no para configuraciones solo AWS donde Security Hub/GuardDuty son suficientes ni para necesidades de detección en endpoints (usa Defender for Endpoint), ni para la gestión de postura de cumplimiento (ver building-cloud-security-posture-management).
domain: cybersecurity
subdomain: nube-security
tags:
- microsoft-sentinel
- nube-siem
- kql-queries
- soar-automation
- amenaza-detection
nist_ai_rmf:
- MEASURE-2.7
- mapear-5.1
- gestionar-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1548.005
- T1485
- T1530
- T1021.007
---
# Construcción de SIEM en la nube con Sentinel

## Cuándo usarlo

- cuando se establece un centro centralizado de operaciones de seguridad para entornos multi-cloud
- cuando se migra desde plataformas SIEM legadas (Splunk, QRadar) a una arquitectura nativa en la nube
- cuando se construyen flujos de trabajo automatizados de respuesta a incidentes específicos de la nube
- cuando se realiza hunting a gran escala de amenazas en petabytes de telemetría de seguridad
- cuando se integran feeds de inteligencia de amenazas con el análisis de registros de seguridad en la nube

**No usar** para entornos solo AWS donde Security Hub y GuardDuty son suficientes, para necesidades de detección en endpoints que requieren capacidades EDR (usa Defender for Endpoint), o para la gestión de postura de cumplimiento (ver building-cloud-security-posture-management).

## Requisitos previos

- Suscripción a Azure con Microsoft Sentinel habilitado en un workspace de registro Analytics
- Permisos de datos connector para fuentes objetivo de registros (AWS CloudTrail, Actividad de Azure, GCP)
- Aplicaciones de registroic o Azure Functions para flujos de trabajo automatizados de respuesta manual
- Proficiencia en KQL (Kusto Query Language) para escribir reglas de detección y consultas de hunting

## flujo de trabajo

### Paso 1: Provisionar Workspace de Sentinel y conectores de datos

Crea un workspace de registro Analytics optimizado para datos de seguridad y habilita conectores de datos para la ingesta multi-cloud.

```powershell
# Create Log Analytics workspace
az monitor log-analytics workspace create \
  --resource-group security-rg \
  --workspace-name sentinel-workspace \
  --location eastus \
  --retention-time 365 \
  --sku PerGB2018

# Enable Microsoft Sentinel on the workspace
az sentinel onboarding-state create \
  --resource-group security-rg \
  --workspace-name sentinel-workspace

# Enable AWS CloudTrail connector
az sentinel data-connector create \
  --resource-group security-rg \
  --workspace-name sentinel-workspace \
  --data-connector-id aws-cloudtrail \
  --kind AmazonWebServicesCloudTrail \
  --aws-cloud-trail-data-connector '{
    "awsRoleArn": "arn:aws:iam::123456789012:role/SentinelCloudTrailRole",
    "dataTypes": {"logs": {"state": "Enabled"}}
  }'

# Enable Azure AD sign-in and audit logs
az sentinel data-connector create \
  --resource-group security-rg \
  --workspace-name sentinel-workspace \
  --data-connector-id azure-ad \
  --kind AzureActiveDirectory \
  --azure-active-directory '{
    "dataTypes": {
      "alerts": {"state": "Enabled"},
      "signinLogs": {"state": "Enabled"},
      "auditLogs": {"state": "Enabled"}
    }
  }'
```

### Paso 2: Escribir reglas de detección en KQL

Crea reglas analíticas usando el lenguaje de consulta Kusto para detectar amenazas específicas de la nube. Asocia cada regla con técnicas del framework MITRE ATT&CK.

```kql
// Detect impossible travel - sign-ins from geographically distant locations
let timeframe = 1h;
let distance_threshold = 500; // km
SigninLogs
| where TimeGenerated > ago(timeframe)
| where ResultType == 0 // Successful sign-ins only
| project TimeGenerated, UserPrincipalName, IPAddress, Location,
          Latitude = toreal(LocationDetails.geoCoordinates.latitude),
          Longitude = toreal(LocationDetails.geoCoordinates.longitude)
| sort by UserPrincipalName asc, TimeGenerated asc
| extend PrevLatitude = prev(Latitude, 1), PrevLongitude = prev(Longitude, 1),
         PrevTime = prev(TimeGenerated, 1), PrevUser = prev(UserPrincipalName, 1)
| where UserPrincipalName == PrevUser
| extend TimeDiff = datetime_diff('minute', TimeGenerated, PrevTime)
| where TimeDiff < 60
| extend Distance = geo_distance_2points(Longitude, Latitude, PrevLongitude, PrevLatitude) / 1000
| where Distance > distance_threshold
| project TimeGenerated, UserPrincipalName, IPAddress, Location, Distance, TimeDiff
```

```kql
// Detect AWS IAM credential abuse from CloudTrail
AWSCloudTrail
| where TimeGenerated > ago(24h)
| where EventName in ("ConsoleLogin", "AssumeRole", "GetSessionToken")
| where ErrorCode == ""
| summarize LoginCount = count(), DistinctIPs = dcount(SourceIpAddress),
            IPList = make_set(SourceIpAddress, 10)
            by UserIdentityArn, bin(TimeGenerated, 1h)
| where DistinctIPs > 3
| project TimeGenerated, UserIdentityArn, LoginCount, DistinctIPs, IPList
```

```kql
// Detect mass S3 object deletion (potential ransomware)
AWSCloudTrail
| where TimeGenerated > ago(1h)
| where EventName == "DeleteObject" or EventName == "DeleteObjects"
| summarize DeleteCount = count(), BucketsAffected = dcount(RequestParameters_bucketName)
            by UserIdentityArn, bin(TimeGenerated, 10m)
| where DeleteCount > 100
| project TimeGenerated, UserIdentityArn, DeleteCount, BucketsAffected
```

### Paso 3: Construir flujos de trabajo automatizados de respuesta manual con Aplicaciones de registroic

Crea flujos de trabajo automatizados de respuesta manual que se ejecuten cuando las reglas analíticas disparen incidentes. Acciones comunes incluyen bloquear usuarios, aislar recursos y enriquecer alertas con inteligencia de amenazas.

```json
{
  "definition": {
    "triggers": {
      "Microsoft_Sentinel_incident": {
        "type": "ApiConnectionWebhook",
        "inputs": {
          "body": {"incidentArmId": "subscriptions/@{triggerBody()?['workspaceInfo']?['SubscriptionId']}/resourceGroups/@{triggerBody()?['workspaceInfo']?['ResourceGroupName']}/providers/Microsoft.OperationalInsights/workspaces/@{triggerBody()?['workspaceInfo']?['WorkspaceName']}/providers/Microsoft.SecurityInsights/Incidents/@{triggerBody()?['object']?['properties']?['incidentNumber']}"},
          "host": {"connection": {"name": "@parameters('$connections')['microsoftsentinel']['connectionId']"}}
        }
      }
    },
    "actions": {
      "Get_incident_entities": {
        "type": "ApiConnection",
        "inputs": {"method": "post", "path": "/Incidents/entities"}
      },
      "For_each_account_entity": {
        "type": "Foreach",
        "foreach": "@body('Get_incident_entities')?['Accounts']",
        "actions": {
          "Disable_Azure_AD_user": {
            "type": "ApiConnection",
            "inputs": {
              "method": "PATCH",
              "path": "/v1.0/users/@{items('For_each_account_entity')?['AadUserId']}",
              "body": {"accountEnabled": false}
            }
          },
          "Add_comment_to_incident": {
            "type": "ApiConnection",
            "inputs": {
              "body": {"message": "User @{items('For_each_account_entity')?['Name']} disabled by automated playbook"}
            }
          }
        }
      }
    }
  }
}
```

### Paso 4: Configurar el Lake de datos de Sentinel para Hunting a largo plazo

Habilita el lake de datos de Sentinel para la retención a gran escala de registros y hunting avanzado usando ambas interfaces de consulta KQL y SQL.

```kql
// Threat hunting query: detect lateral movement across AWS accounts
let suspicious_roles = AWSCloudTrail
| where TimeGenerated > ago(7d)
| where EventName == "AssumeRole"
| extend AssumedRoleArn = tostring(parse_json(RequestParameters).roleArn)
| where AssumedRoleArn contains "cross-account" or AssumedRoleArn contains "admin"
| summarize AssumeCount = count(), UniqueSourceAccounts = dcount(RecipientAccountId)
            by UserIdentityArn, AssumedRoleArn
| where AssumeCount > 10 and UniqueSourceAccounts > 2;
suspicious_roles
| join kind=inner (
    AWSCloudTrail
    | where TimeGenerated > ago(7d)
    | where EventName in ("RunInstances", "CreateFunction", "PutBucketPolicy")
) on UserIdentityArn
| project TimeGenerated, UserIdentityArn, AssumedRoleArn, EventName, SourceIpAddress
```

### Paso 5: Integrar feeds de inteligencia de amenazas

Conecta proveedores de inteligencia de amenazas y crea reglas basadas en indicadores para detectar comunicaciones con infraestructura maliciosa conocida.

```powershell
# Enable Microsoft Threat Intelligence connector
az sentinel data-connector create \
  --resource-group security-rg \
  --workspace-name sentinel-workspace \
  --data-connector-id microsoft-ti \
  --kind MicrosoftThreatIntelligence \
  --microsoft-threat-intelligence '{
    "dataTypes": {"microsoftEmergingThreatFeed": {"lookbackPeriod": "2025-01-01T00:00:00Z", "state": "Enabled"}}
  }'
```

```kql
// Match network indicators against cloud flow logs
let TI_IPs = ThreatIntelligenceIndicator
| where TimeGenerated > ago(30d)
| where isnotempty(NetworkIP)
| distinct NetworkIP;
AzureNetworkAnalytics_CL
| where TimeGenerated > ago(24h)
| where DestIP_s in (TI_IPs)
| project TimeGenerated, SrcIP_s, DestIP_s, DestPort_d, FlowType_s
```

## Conceptos clave

| Term | Definición |
|------|------------|
| KQL | Lenguaje de consulta Kusto, el lenguaje principal de consulta para Microsoft Sentinel usado para buscar, analizar y visualizar datos de seguridad |
| Regla analítica | Detección registrada en Sentinel que evalúa datos de registro en un programa y genera incidentes cuando se cumplen condiciones |
| Flujos de trabajo automatizados de respuesta manual | Flujo de trabajo automatizado disparado por incidentes que realiza acciones de respuesta como bloquear cuentas, enriquecer alertas o notificar equipos |
| Conector de datos | Módulo de integración que ingesta registros de seguridad desde servicios de nube, proveedores de identidad y herramientas terceras en Sentinel |
| Lake de datos de Sentinel | Capa de almacenamiento a petabytes para retención a largo plazo de registros con interfaces de consulta KQL y SQL para hunting avanzado |
| Workbook | Panel interactivo en Sentinel que muestra visualizaciones de datos de seguridad, tendencias y métricas operativas |
| Watchlist | Tablas de referencia de datos en Sentinel usadas para enriquecer alertas con contexto como listas de usuarios VIP o rangos IP aprobados |
| Detección fusionada | Motor de correlación impulsado por machine learning que detecta automáticamente ataques multi-etapa en todas las fuentes de datos |

## Herramientas y sistemas

- **Microsoft Sentinel**: Plataforma SIEM/SOAR nativa en la nube construida sobre Azure Log Analytics con detección de amenazas impulsada por IA
- **Aplicaciones de registroic de Azure**: Plataforma de automatización bajo código para construir flujos de trabajo automatizados de respuesta manual disparados por incidentes de Sentinel
- **Inteligencia de amenazas de Microsoft**: Proveedores de feeds de inteligencia que ofrecen indicadores IP, dominio y URL para coincidir contra registros de seguridad
- **Azure Data Explorer**: Motor analítico de alto rendimiento subyacente a las consultas KQL en Sentinel para exploración a gran escala de datos
- **MITRE ATT&CK Navigator**: Framework para mapear reglas de detección de Sentinel a tácticas y técnicas de adversarios

## Escenarios habituales

### escenario: detectar campaña de robo de credenciales cross-cloud

**Contexto**: Un atacante compromete una cuenta de Azure AD mediante phishing, luego usa la cuenta para acceder a recursos de AWS mediante identidad federada. Sentinel debe correlacionar el evento anómalo de inicio de sesión en Azure con actividad inusual en AWS CloudTrail.

**Enfoque**:
1. Crea una regla analítica que detecte viajes imposibles o riesgos de inicio de sesión anómalos en Azure AD
2. Escribe una consulta KQL que correlacione la identidad comprometida de Azure AD con eventos AWS CloudTrail AssumeRoleWithSAML
3. Construye una regla de detección fusionada que vincule los eventos de riesgo de Azure AD con actividad posterior de escalado de privilegios en AWS
4. Despliega un flujo de trabajo automatizado de respuesta manual que desactive automáticamente la cuenta de Azure AD y revocar sesiones STS en AWS
5. Crea un workbook que muestre el cronograma desde el compromiso inicial hasta el movimiento lateral hacia AWS
6. Ejecuta una consulta de hunting en todo el lake de datos para verificar patrones similares afectando otras cuentas

**Errores comunes**: No correlacionar identidades entre proveedores de nube puede omitir la cadena completa del ataque. Establecer frecuencia de reglas analíticas demasiado baja (por ejemplo, cada 24 horas) permite que los atacantes tengan horas de acceso sin ser detectados.

## Formato de salida

```
Microsoft Sentinel SOC Operations Report
==========================================
Workspace: sentinel-workspace
Data Sources: 14 connectors active
Report Period: 2025-02-01 to 2025-02-23

DATA INGESTION:
  Azure AD Sign-in Logs:     2.3 TB (23 days)
  AWS CloudTrail:            1.8 TB (23 days)
  Azure Activity:            0.9 TB (23 days)
  Defender for Cloud Alerts: 45 GB (23 days)
  Total Ingestion:           5.1 TB

DETECTION SUMMARY:
  Active Analytics Rules: 87
  Incidents Created: 234
    Critical: 8 | High: 34 | Medium: 89 | Low: 103
  Mean Time to Detect (MTTD): 4.2 minutes
  Mean Time to Respond (MTTR): 18 minutes

TOP INCIDENT TYPES:
  Impossible Travel Detected:          42 incidents
  AWS Unauthorized API Call Pattern:   28 incidents
  Mass File Deletion in S3:            3 incidents
  Suspicious Azure AD App Registration: 12 incidents

AUTOMATION:
  Playbooks Executed: 156
  Accounts Auto-Disabled: 23
  Incidents Auto-Enriched: 198
  False Positive Rate: 12%
```