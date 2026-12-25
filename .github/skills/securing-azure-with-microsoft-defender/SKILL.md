---
name: aseguramiento-de-azure-con-microsoft-defender
description: 'Despliega y configura Microsoft Defender for Cloud como un CNAPP para
  entornos Azure, multinube e híbridos: habilitación de planes de Defender para servidores,
  contenedores, almacenamiento y bases de datos, configuración de recomendaciones y gestión de Secure
  Score a través del portal unificado de Defender. Úsese al incorporar cargas de trabajo a Defender
  for Cloud o al configurar protección de cargas de trabajo en la nube y monitoreo de amenazas.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- microsoft-defender
- seguridad-de-azure
- cnapp
- secure-score
- proteccion-de-cargas-de-trabajo-en-la-nube
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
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
- T1530
- T1537
- T1580
- T1610
---

# Aseguramiento de Azure con Microsoft Defender

## Cuándo Usar

- Al desplegar protección de cargas de trabajo en la nube en suscripciones y grupos de recursos de Azure
- Al establecer una línea base de Secure Score y priorizar recomendaciones de seguridad
- Al extender la protección contra amenazas a entornos multinube incluyendo AWS y GCP
- Al habilitar seguridad de contenedores para clústeres AKS y Azure Container Registry
- Al integrar la seguridad de cargas de trabajo de IA con el panel de seguridad de Datos e IA

**No usar** para entornos exclusivamente de AWS (consulte `implementing-aws-security-hub`), para configuración de proveedores de identidad (consulte `managing-cloud-identity-with-okta`) ni para gestión de reglas de firewall a nivel de red (consulte `implementing-cloud-waf-rules`).

## Requisitos Previos

- Suscripción de Azure con rol de Security Admin o Contributor
- Iniciativa de Azure Policy para Defender for Cloud habilitada a nivel de grupo de administración
- Espacio de trabajo de Log Analytics aprovisionado para la recopilación de datos de seguridad
- Planes de Microsoft Defender for Cloud con licencia (P1 o P2 para protección de servidores)

## Flujo de Trabajo

### Paso 1: Habilitar Planes de Defender for Cloud

Active los planes de Defender para cada tipo de carga de trabajo: Servidores, Contenedores, App Service, Almacenamiento, Bases de Datos, Key Vault, Resource Manager y DNS. Cada plan proporciona detección especializada de amenazas y evaluación de vulnerabilidades.

```powershell
# Enable Defender for Servers Plan 2
az security pricing create --name VirtualMachines --tier Standard --subplan P2

# Enable Defender for Containers
az security pricing create --name Containers --tier Standard

# Enable Defender for Storage with malware scanning
az security pricing create --name StorageAccounts --tier Standard \
  --extensions '[{"name":"OnUploadMalwareScanning","isEnabled":"True",
  "additionalExtensionProperties":{"CapGBPerMonthPerStorageAccount":"5000"}}]'

# Enable Defender for Databases
az security pricing create --name SqlServers --tier Standard
az security pricing create --name CosmosDbs --tier Standard

# Enable Defender for Key Vault
az security pricing create --name KeyVaults --tier Standard

# Verify all enabled plans
az security pricing list --query "[?pricingTier=='Standard'].{Plan:name, Tier:pricingTier, SubPlan:subPlan}" -o table
```

### Paso 2: Configurar Conectores de Entorno para Multinube

Conecte cuentas de AWS y proyectos de GCP a Defender for Cloud para una gestión unificada de la postura de seguridad entre proveedores en la nube.

```powershell
# Create AWS connector for CSPM
az security security-connector create \
  --name aws-production-connector \
  --resource-group security-rg \
  --environment-name AWS \
  --hierarchy-identifier "123456789012" \
  --offerings '[{
    "offeringType": "CspmMonitorAws",
    "nativeCloudConnection": {"cloudRoleArn": "arn:aws:iam::123456789012:role/DefenderForCloudRole"}
  }]'

# Create GCP connector
az security security-connector create \
  --name gcp-production-connector \
  --resource-group security-rg \
  --environment-name GCP \
  --hierarchy-identifier "my-gcp-project-id" \
  --offerings '[{"offeringType": "CspmMonitorGcp"}]'
```

### Paso 3: Revisar y Priorizar Recomendaciones de Secure Score

Analice el Secure Score en todas las suscripciones. Cada recomendación incluye una prioridad de riesgo basada en la exposición del activo, la exposición a internet y el contexto de inteligencia de amenazas.

```powershell
# Get current Secure Score
az security secure-score list \
  --query "[].{Name:displayName, Score:current, Max:max, Percentage:percentage}" -o table

# List unhealthy recommendations sorted by severity
az security assessment list \
  --query "[?properties.status.code=='Unhealthy'].{Name:properties.displayName, Severity:properties.metadata.severity, Resources:properties.resourceDetails.id}" \
  --output table

# Get specific recommendation details
az security assessment show \
  --assessment-name "4fb67663-9ab9-475d-b026-8c544cced439" \
  --query "{Name:properties.displayName, Description:properties.metadata.description, Remediation:properties.metadata.remediationDescription}"
```

### Paso 4: Configurar Controles Adaptativos de Aplicaciones y Acceso JIT

Habilite el acceso Just-In-Time (JIT) a VM para reducir la superficie de ataque abriendo los puertos de administración solo cuando sea necesario, y despliegue controles adaptativos de aplicaciones para incluir ejecutables aprobados en una lista blanca.

```powershell
# Enable JIT VM access policy
az security jit-policy create \
  --resource-group production-rg \
  --location eastus \
  --name default \
  --virtual-machines '[{
    "id": "/subscriptions/sub-id/resourceGroups/production-rg/providers/Microsoft.Compute/virtualMachines/web-server-01",
    "ports": [
      {"number": 22, "protocol": "TCP", "allowedSourceAddressPrefix": "10.0.0.0/8", "maxRequestAccessDuration": "PT3H"},
      {"number": 3389, "protocol": "TCP", "allowedSourceAddressPrefix": "10.0.0.0/8", "maxRequestAccessDuration": "PT1H"}
    ]
  }]'

# Request JIT access
az security jit-policy initiate \
  --resource-group production-rg \
  --location eastus \
  --name default \
  --virtual-machines '[{
    "id": "/subscriptions/sub-id/resourceGroups/production-rg/providers/Microsoft.Compute/virtualMachines/web-server-01",
    "ports": [{"number": 22, "duration": "PT1H", "allowedSourceAddressPrefix": "203.0.113.10"}]
  }]'
```

### Paso 5: Configurar Alertas de Seguridad y Automatización de Flujos de Trabajo

Configure la automatización de flujos de trabajo para activar Logic Apps o Azure Functions cuando se generen alertas de seguridad. Configure notificaciones por correo electrónico para alertas de gravedad Crítica y Alta.

```powershell
# Create workflow automation for high severity alerts
az security automation create \
  --name high-severity-alert-automation \
  --resource-group security-rg \
  --scopes '[{"description": "Production subscription", "scopePath": "/subscriptions/<sub-id>"}]' \
  --sources '[{
    "eventSource": "Alerts",
    "ruleSets": [{"rules": [{"propertyJPath": "Severity", "propertyType": "String", "expectedValue": "High", "operator": "Equals"}]}]
  }]' \
  --actions '[{
    "logicAppResourceId": "/subscriptions/<sub-id>/resourceGroups/security-rg/providers/Microsoft.Logic/workflows/alert-handler",
    "actionType": "LogicApp"
  }]'

# Configure email notifications
az security contact create \
  --name default \
  --email "soc-team@company.com" \
  --alert-notifications "on" \
  --alerts-to-admins "on"
```

### Paso 6: Habilitar el Gráfico de Seguridad en la Nube y el Análisis de Rutas de Ataque

Utilice el gráfico de seguridad en la nube para visualizar las rutas de ataque que los adversarios podrían explotar para llegar a activos críticos. Priorice la remediación en función de la explotabilidad real en lugar de la gravedad individual de los hallazgos.

```
# Query attack paths via Resource Graph
az graph query -q "
  securityresources
  | where type == 'microsoft.security/attackpaths'
  | extend riskLevel = properties.riskLevel
  | extend entryPoint = properties.attackPathDisplayName
  | where riskLevel == 'Critical'
  | project entryPoint, riskLevel, properties.description
  | limit 20
"
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Secure Score | Medida numérica de la postura de seguridad de una organización basada en el porcentaje de recomendaciones de seguridad implementadas, puntuada por suscripción y agregada a nivel de grupo de administración |
| Gráfico de Seguridad en la Nube | Base de datos de grafos que mapea las relaciones entre recursos en la nube, identidades, exposición de red y vulnerabilidades para identificar rutas de ataque explotables |
| Análisis de Rutas de Ataque | Visualización de cadenas de ataque de varios pasos que un adversario podría seguir desde un punto de entrada hasta un objetivo de alto valor, priorizadas por explotabilidad real |
| Acceso Just-In-Time | Control de seguridad que bloquea los puertos de administración de forma predeterminada y los abre temporalmente tras una solicitud aprobada, reduciendo la superficie de ataque de la VM |
| Controles Adaptativos de Aplicaciones | Lista de permitidos basada en aprendizaje automático que recomienda qué aplicaciones deben ejecutarse en las VM y alerta sobre desviaciones |
| Defender CSPM | Plan mejorado de gestión de postura de seguridad en la nube que ofrece escaneo sin agente, análisis de rutas de ataque y capacidades de gráfico de seguridad en la nube |
| Conector de Seguridad | Punto de integración que conecta entornos de AWS o GCP a Defender for Cloud para la gestión de postura multinube |

## Herramientas y Sistemas

- **Microsoft Defender for Cloud**: Plataforma CNAPP principal que proporciona CSPM, CWP y protección contra amenazas en Azure, AWS y GCP
- **Azure Resource Graph**: Motor de consultas para explorar datos del gráfico de seguridad en la nube y rutas de ataque a escala
- **Azure Logic Apps**: Plataforma de automatización de flujos de trabajo para crear playbooks de remediación activados por alertas de Defender
- **Microsoft Defender Portal**: Consola unificada de operaciones de seguridad que integra Defender for Cloud con XDR, Sentinel e inteligencia de amenazas
- **Azure Policy**: Motor de gobernanza para imponer recomendaciones de Defender for Cloud como requisitos de cumplimiento

## Escenarios Comunes

### Escenario: Servidor SQL Expuesto a Internet con Vulnerabilidad Conocida

**Contexto**: Defender for Cloud identifica un servidor Azure SQL con un punto final público, un CVE crítico sin parchear y una entidad de servicio con permisos de propietario de base de datos que también tiene acceso a un Key Vault que contiene claves de cifrado de producción.

**Enfoque**:
1. Revisar la ruta de ataque en el gráfico de seguridad en la nube que muestra: Internet -> SQL Server (CVE) -> Entidad de Servicio -> Key Vault
2. Restringir de inmediato el firewall de SQL Server únicamente a puntos finales privados
3. Aplicar el parche de seguridad de SQL Server a través de Azure Update Management
4. Rotar las credenciales de la entidad de servicio y limitar sus permisos solo a las operaciones de base de datos necesarias
5. Agregar una política de acceso de Key Vault que requiera que la entidad de servicio se autentique mediante identidad administrada en lugar de credenciales basadas en secretos
6. Verificar que la ruta de ataque esté resuelta en Defender CSPM dentro de las 24 horas

**Errores Comunes**: Enfocarse únicamente en la vulnerabilidad SQL pasa por alto la ruta de movimiento lateral hacia Key Vault. Restringir el punto final sin actualizar las cadenas de conexión de la aplicación provoca una interrupción del servicio.

## Formato de Salida

```
Microsoft Defender for Cloud Security Report
=============================================
Tenant: acme-corp.onmicrosoft.com
Subscriptions Monitored: 12
Report Date: 2025-02-23

SECURE SCORE: 72/100

DEFENDER PLANS STATUS:
  Servers (P2):     ENABLED - 156 VMs covered
  Containers:       ENABLED - 8 AKS clusters covered
  Storage:          ENABLED - 342 storage accounts, malware scanning active
  Databases:        ENABLED - 23 SQL servers, 5 Cosmos DB accounts
  Key Vault:        ENABLED - 18 vaults monitored
  AWS Connector:    ENABLED - 3 accounts connected
  GCP Connector:    ENABLED - 2 projects connected

CRITICAL ATTACK PATHS:
  [AP-001] Internet -> VM (RDP open) -> Managed Identity -> Storage (PII data)
    Risk: Critical | Affected Resources: 3 | Remediation: Close RDP, restrict MI scope
  [AP-002] Internet -> App Service (SQLi vuln) -> SQL DB -> Service Principal -> Key Vault
    Risk: Critical | Affected Resources: 5 | Remediation: Patch app, private endpoint

ALERT SUMMARY (Last 30 Days):
  Critical: 5 | High: 23 | Medium: 67 | Low: 134
  Top Alert Types:
    - Suspicious login activity (18)
    - Malware detected in storage (7)
    - Anomalous resource deployment (12)
```
