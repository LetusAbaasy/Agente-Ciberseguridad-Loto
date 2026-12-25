---
name: implementing-azure-defender-for-cloud
description: 'Habilita Microsoft Defender for Cloud (CSPM + CWPP) en VMs, contenedores,
  SQL, almacenamiento y Key Vault, usando Azure Policy para evaluación, Log Analytics
  para telemetría, Azure Arc para cobertura híbrida y Logic Apps para respuesta automatizada.
  Usar para monitoreo de seguridad en Azure, remediación adaptativa o evaluación de
  cumplimiento normativo; no para protección exclusiva fuera de Azure ni defensa de
  identidad (Defender for Identity).

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- azure
- defender-for-cloud
- cspm
- cwpp
- security-recommendations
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

# Implementar Azure Defender for Cloud

## Cuándo Usar

- Al habilitar monitoreo integral de seguridad en suscripciones de Azure
- Al implementar protección de cargas de trabajo en la nube para VMs, contenedores, SQL, almacenamiento y Key Vault
- Cuando los requisitos de cumplimiento exijan evaluación continua frente a marcos normativos
- Al construir controles de seguridad adaptativos que respondan a amenazas detectadas
- Al centralizar hallazgos de seguridad de cargas de trabajo nativas de Azure e híbridas

**No usar** exclusivamente para protección de cargas de trabajo fuera de Azure (usar AWS Security Hub o GCP SCC), para pruebas de seguridad a nivel de aplicación (usar Azure DevOps DAST/SAST), ni para protección específica de identidad (usar Microsoft Defender for Identity).

## Requisitos Previos

- Suscripción de Azure con rol Contributor o Security Admin
- Azure Policy habilitado para evaluación de cumplimiento
- Espacio de trabajo de Log Analytics para recopilación de datos de diagnóstico
- Máquinas conectadas a Azure Arc para protección de servidores híbridos
- Nivel de precios configurado en Standard para planes Defender (el nivel gratuito ofrece solo CSPM)

## Flujo de Trabajo

### Paso 1: Habilitar Planes de Defender for Cloud

Habilitar los planes Defender apropiados para cada tipo de carga de trabajo que requiera protección.

```bash
# Enable Defender for Cloud CSPM (foundational posture management)
az security pricing create --name CloudPosture --tier standard

# Enable Defender for Servers
az security pricing create --name VirtualMachines --tier standard \
  --subplan P2

# Enable Defender for Containers
az security pricing create --name Containers --tier standard

# Enable Defender for Storage
az security pricing create --name StorageAccounts --tier standard \
  --subplan PerStorageAccount

# Enable Defender for SQL
az security pricing create --name SqlServers --tier standard

# Enable Defender for Key Vault
az security pricing create --name KeyVaults --tier standard

# Enable Defender for App Service
az security pricing create --name AppServices --tier standard

# Verify all enabled plans
az security pricing list \
  --query "[].{Plan:name, Tier:pricingTier, SubPlan:subPlan}" -o table
```

### Paso 2: Configurar Aprovisionamiento Automático de Agentes de Seguridad

Habilitar el despliegue automático de agentes de monitoreo en VMs y contenedores.

```bash
# Enable auto-provisioning of Log Analytics agent
az security auto-provisioning-setting update \
  --name default --auto-provision on

# Configure Log Analytics workspace for data collection
az security workspace-setting create \
  --name default \
  --target-workspace "/subscriptions/SUB_ID/resourceGroups/RG/providers/Microsoft.OperationalInsights/workspaces/SecurityWorkspace"

# Enable Defender for Containers auto-provisioning components
az security setting update \
  --name Sentinel \
  --setting-kind DataExportSettings

# Verify auto-provisioning status
az security auto-provisioning-setting list -o table
```

### Paso 3: Revisar y Priorizar Recomendaciones de Seguridad

Obtener recomendaciones de seguridad y priorizar la remediación según el impacto en el secure score.

```bash
# Get the current secure score
az security secure-score list \
  --query "[].{Name:displayName, Current:current, Max:max, Percentage:percentage}" -o table

# List all active security recommendations
az security assessment list \
  --query "[?status.code=='Unhealthy'].{Name:displayName, Severity:metadata.severity, Category:metadata.category, ResourceCount:status.cause}" \
  -o table

# Get recommendations sorted by severity
az security assessment list \
  --query "[?status.code=='Unhealthy'] | sort_by(@, &metadata.severity)" \
  -o table

# Get detailed recommendation with remediation steps
az security assessment show \
  --name ASSESSMENT_ID \
  --query "{Name:displayName, Description:metadata.description, Severity:metadata.severity, Remediation:metadata.remediationDescription}"

# List recommendations by control
az security secure-score-controls list \
  --query "[].{Control:displayName, CurrentScore:current, MaxScore:max, NotHealthy:notHealthyResourceCount}" \
  -o table
```

### Paso 4: Configurar Panel de Cumplimiento Normativo

Habilitar estándares de cumplimiento y monitorear la adherencia entre suscripciones.

```bash
# List available regulatory compliance standards
az security regulatory-compliance-standards list \
  --query "[].{Standard:name, State:state}" -o table

# Enable specific compliance standards
az security regulatory-compliance-standards update \
  --name "CIS-Azure-2.0" --state "Enabled"

az security regulatory-compliance-standards update \
  --name "PCI-DSS-4.0" --state "Enabled"

az security regulatory-compliance-standards update \
  --name "NIST-SP-800-53-R5" --state "Enabled"

# Get compliance status for a specific standard
az security regulatory-compliance-controls list \
  --standard-name "CIS-Azure-2.0" \
  --query "[].{Control:id, Description:displayName, State:state, PassedResources:passedResources, FailedResources:failedResources}" \
  -o table

# Get failing assessments for a control
az security regulatory-compliance-assessments list \
  --standard-name "CIS-Azure-2.0" \
  --control-name "2.1" \
  --query "[?state=='Failed'].{Assessment:id, State:state}" -o table
```

### Paso 5: Configurar Alertas de Seguridad y Automatización

Configurar notificaciones de alerta y flujos de respuesta automatizada.

```bash
# Create security contact for alert notifications
az security contact create \
  --name "SecurityTeam" \
  --email "security-ops@company.com" \
  --phone "+1-555-0199" \
  --alert-notifications on \
  --alerts-to-admins on

# List active security alerts
az security alert list \
  --query "[?status=='Active'].{Name:alertDisplayName, Severity:severity, Time:timeGeneratedUtc, Status:status}" \
  -o table

# Create workflow automation for high-severity alerts (Logic App trigger)
az security automation create \
  --name "high-severity-alert-response" \
  --resource-group "security-rg" \
  --scopes "[{\"description\":\"Full subscription\",\"scopePath\":\"/subscriptions/SUB_ID\"}]" \
  --sources "[{
    \"eventSource\":\"Alerts\",
    \"ruleSets\":[{
      \"rules\":[{
        \"propertyJPath\":\"Severity\",
        \"propertyType\":\"String\",
        \"expectedValue\":\"High\",
        \"operator\":\"Equals\"
      }]
    }]
  }]" \
  --actions "[{
    \"logicAppResourceId\":\"/subscriptions/SUB_ID/resourceGroups/security-rg/providers/Microsoft.Logic/workflows/alert-response\",
    \"actionType\":\"LogicApp\"
  }]"
```

### Paso 6: Implementar Controles Adaptativos de Aplicaciones y Acceso JIT a VMs

Configurar funciones avanzadas de protección de cargas de trabajo para seguridad en tiempo de ejecución.

```bash
# Enable Just-In-Time VM access
az security jit-policy create \
  --resource-group "production-rg" \
  --name "jit-policy" \
  --virtual-machines "[{
    \"id\":\"/subscriptions/SUB_ID/resourceGroups/production-rg/providers/Microsoft.Compute/virtualMachines/web-server-01\",
    \"ports\":[
      {\"number\":22,\"protocol\":\"TCP\",\"allowedSourceAddressPrefix\":\"*\",\"maxRequestAccessDuration\":\"PT3H\"},
      {\"number\":3389,\"protocol\":\"TCP\",\"allowedSourceAddressPrefix\":\"*\",\"maxRequestAccessDuration\":\"PT3H\"}
    ]
  }]"

# Request JIT access when needed
az security jit-policy initiate \
  --resource-group "production-rg" \
  --name "jit-policy" \
  --virtual-machines "[{
    \"id\":\"VM_ID\",
    \"ports\":[{\"number\":22,\"endTimeUtc\":\"2026-02-23T15:00:00Z\",\"allowedSourceAddressPrefix\":\"10.0.1.50\"}]
  }]"

# Review adaptive application control recommendations
az security adaptive-application-controls list \
  --query "[].{Group:displayName, Recommendation:recommendationAction, VMCount:vmRecommendations|length(@)}" \
  -o table
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Microsoft Defender for Cloud | Plataforma de seguridad nativa de Azure que proporciona CSPM y protección de cargas de trabajo (CWP) en entornos Azure, híbridos y multinube |
| Secure Score | Medida numérica de la postura de seguridad de una organización basada en el porcentaje de recomendaciones de seguridad implementadas |
| Recomendación de Seguridad | Guía accionable de Defender for Cloud para mejorar la postura de seguridad, priorizada por severidad e impacto en secure score |
| Plan Defender | Nivel de protección específico por carga de trabajo (Servidores, Contenedores, SQL, Almacenamiento, etc.) que habilita detección avanzada de amenazas |
| Acceso Just-In-Time (JIT) a VM | Función que reduce la superficie de ataque bloqueando puertos de administración (SSH/RDP) por defecto y otorgando acceso temporal bajo solicitud |
| Controles Adaptativos de Aplicaciones | Lista de permitidos basada en aprendizaje automático que recomienda qué aplicaciones deben poder ejecutarse en las VMs |

## Herramientas y Sistemas

- **Microsoft Defender for Cloud**: Plataforma central de seguridad con capacidades CSPM, CWP y cumplimiento normativo
- **Azure Policy**: Servicio de gobernanza usado por Defender for Cloud para evaluar y aplicar configuraciones de seguridad
- **Log Analytics Workspace**: Almacén backend para la telemetría de seguridad recopilada por agentes de Defender
- **Azure Logic Apps**: Automatización de flujos de trabajo para respuesta a incidentes activada por alertas de Defender
- **Azure Arc**: Extiende la protección de Defender for Cloud a servidores y clústeres de Kubernetes híbridos y multinube

## Escenarios Comunes

### Escenario: Desplegar Defender for Cloud en una Empresa con Múltiples Suscripciones

**Contexto**: Una empresa con 20 suscripciones de Azure necesita habilitar Defender for Cloud con protección de servidores, contenedores y SQL mientras establece una línea base de cumplimiento con CIS Azure 2.0.

**Enfoque**:
1. Habilitar el plan CSPM (CloudPosture) en todas las suscripciones usando una iniciativa de Azure Policy
2. Habilitar Defender for Servers P2, Containers y SQL en suscripciones de producción
3. Configurar el aprovisionamiento automático para desplegar agentes de Log Analytics en todas las VMs
4. Habilitar estándares de cumplimiento CIS Azure 2.0 y PCI DSS 4.0
5. Crear contactos de seguridad y configurar notificaciones de alerta para el equipo SOC
6. Configurar automatización de flujos para alertas de severidad Alta mediante Logic Apps
7. Habilitar acceso JIT a VMs para todos los servidores de producción para eliminar exposición persistente SSH/RDP
8. Crear un informe semanal de Secure Score para los interesados ejecutivos

**Errores Comunes**: Defender for Servers P2 cobra por servidor por hora. En entornos con muchas VMs los costos pueden escalar rápido. Usar Defender for Servers P1 para desarrollo y P2 solo para producción. El aprovisionamiento automático de agentes puede entrar en conflicto con despliegues existentes administrados por SCCM u otras herramientas.

## Formato de Salida

```
Microsoft Defender for Cloud Deployment Report
=================================================
Organization: Acme Corp
Subscriptions: 20 (12 production, 8 non-production)
Deployment Date: 2026-02-23

DEFENDER PLANS ENABLED:
  CloudPosture (CSPM):     20 / 20 subscriptions
  Servers P2:              12 / 20 (production only)
  Containers:              12 / 20 (production only)
  SQL:                     12 / 20 (production only)
  Storage:                 20 / 20 all subscriptions
  Key Vault:               20 / 20 all subscriptions

SECURE SCORE:
  Current: 62% (baseline)
  Target: 80% within 90 days

COMPLIANCE STATUS (CIS Azure 2.0):
  Compliant controls:        78 / 142 (55%)
  Non-compliant controls:    52 / 142
  Not applicable:            12 / 142

RECOMMENDATIONS:
  Critical:    8 recommendations affecting 34 resources
  High:       24 recommendations affecting 89 resources
  Medium:     56 recommendations affecting 234 resources
  Low:        34 recommendations affecting 112 resources

SECURITY ALERTS (Last 7 Days):
  High severity:    3
  Medium severity:  12
  Low severity:     28
```
