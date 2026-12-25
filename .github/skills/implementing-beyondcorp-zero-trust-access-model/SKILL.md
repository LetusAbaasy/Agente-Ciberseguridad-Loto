---
name: implementing-beyondcorp-zero-trust-access-model
description: 'Implementa el modelo de acceso Zero Trust BeyondCorp de Google usando
  Cloud IAP, Access Context Manager, Endpoint Verification, Chrome Enterprise Premium
  y BeyondCorp Enterprise Connectors para aplicar acceso consciente de la identidad
  y del dispositivo sin VPN. Usar para reemplazar VPN, exigir verificaciones de postura
  de dispositivo o asegurar el acceso remoto/híbrido a aplicaciones alojadas en GCP
  o locales; no para protocolos sin procesar a nivel de red.

  '
domain: cybersecurity
subdomain: zero-trust-architecture
tags:
- beyondcorp
- zero-trust
- google-cloud
- iap
- identity-aware-proxy
- ztna
- access-context-manager
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1078
- T1190
- T1059
- T1078.004
- T1530
---

# Implementar Modelo de Acceso Zero Trust BeyondCorp

## Cuándo Usar

- Al reemplazar la infraestructura VPN tradicional por acceso a aplicaciones basado en identidad
- Al migrar a Google Cloud y requerir acceso Zero Trust para aplicaciones internas
- Al implementar verificación de confianza del dispositivo como requisito previo para acceder a recursos
- Al necesitar políticas de acceso conscientes del contexto basadas en identidad del usuario, postura del dispositivo y ubicación
- Al asegurar el acceso para fuerza laboral remota e híbrida sin confianza a nivel de red

**No usar** cuando las aplicaciones requieran acceso directo a nivel de red (p. ej., protocolos UDP no admitidos por IAP), para aplicaciones públicas orientadas al consumidor, o cuando la organización carezca de un proveedor de identidad con capacidades MFA.

## Requisitos Previos

- Organización de Google Cloud con Cloud Identity o Google Workspace
- API de Identity-Aware Proxy (IAP) habilitada en el proyecto GCP
- Licencia Chrome Enterprise Premium para verificación de endpoints
- Aplicaciones desplegadas detrás de un balanceador de carga de Google Cloud o en App Engine/Cloud Run
- Extensión Endpoint Verification desplegada en todos los dispositivos corporativos
- API de Access Context Manager habilitada

## Flujo de Trabajo

### Paso 1: Configurar Access Context Manager con Niveles de Acceso

Define niveles de acceso que representen niveles de confianza basados en atributos del dispositivo y del usuario.

```bash
# Enable required APIs
gcloud services enable iap.googleapis.com
gcloud services enable accesscontextmanager.googleapis.com
gcloud services enable beyondcorp.googleapis.com

# Create an access policy (organization level)
gcloud access-context-manager policies create \
  --organization=ORG_ID \
  --title="BeyondCorp Enterprise Policy"

# Create a basic access level for corporate managed devices
cat > corporate-device-level.yaml << 'EOF'
- devicePolicy:
    allowedEncryptionStatuses:
      - ENCRYPTED
    osConstraints:
      - osType: DESKTOP_CHROME_OS
        minimumVersion: "13816.0.0"
      - osType: DESKTOP_WINDOWS
        minimumVersion: "10.0.19045"
      - osType: DESKTOP_MAC
        minimumVersion: "13.0.0"
    requireScreenlock: true
    requireAdminApproval: true
  regions:
    - US
    - GB
    - DE
EOF

gcloud access-context-manager levels create corporate-managed \
  --policy=POLICY_ID \
  --title="Corporate Managed Device" \
  --basic-level-spec=corporate-device-level.yaml

# Create a custom access level using CEL expressions
gcloud access-context-manager levels create high-trust \
  --policy=POLICY_ID \
  --title="High Trust Level" \
  --custom-level-spec=high-trust-cel.yaml
```

### Paso 2: Desplegar Identity-Aware Proxy en Aplicaciones

Habilitar IAP en servicios backend para exigir verificación de identidad antes de otorgar acceso.

```bash
# Create OAuth consent screen
gcloud iap oauth-brands create \
  --application_title="Corporate Applications" \
  --support_email=security@company.com

# Create OAuth client for IAP
gcloud iap oauth-clients create BRAND_NAME \
  --display_name="BeyondCorp IAP Client"

# Enable IAP on a backend service (GCE/GKE behind HTTPS LB)
gcloud compute backend-services update internal-app-backend \
  --iap=enabled,oauth2-client-id=CLIENT_ID,oauth2-client-secret=CLIENT_SECRET \
  --global

# Enable IAP on App Engine
gcloud iap web enable \
  --resource-type=app-engine \
  --oauth2-client-id=CLIENT_ID \
  --oauth2-client-secret=CLIENT_SECRET

# Enable IAP on Cloud Run service
gcloud run services add-iam-policy-binding internal-api \
  --member="serviceAccount:service-PROJECT_NUM@gcp-sa-iap.iam.gserviceaccount.com" \
  --role="roles/run.invoker" \
  --region=us-central1
```

### Paso 3: Configurar Vinculaciones IAM con Condiciones de Nivel de Acceso

Vincular el acceso IAP a grupos específicos con requisitos de nivel de acceso.

```bash
# Grant access to engineering group with corporate device requirement
gcloud iap web add-iam-policy-binding \
  --resource-type=backend-services \
  --service=internal-app-backend \
  --member="group:engineering@company.com" \
  --role="roles/iap.httpsResourceAccessor" \
  --condition="expression=accessPolicies/POLICY_ID/accessLevels/corporate-managed,title=Require Corporate Device"

# Grant access to contractors with high-trust requirement
gcloud iap web add-iam-policy-binding \
  --resource-type=backend-services \
  --service=internal-app-backend \
  --member="group:contractors@company.com" \
  --role="roles/iap.httpsResourceAccessor" \
  --condition="expression=accessPolicies/POLICY_ID/accessLevels/high-trust,title=Require High Trust"

# Configure re-authentication settings (session duration)
gcloud iap settings set --project=PROJECT_ID \
  --resource-type=compute \
  --service=internal-app-backend \
  --reauth-method=LOGIN \
  --max-session-duration=3600s
```

### Paso 4: Desplegar Endpoint Verification en Dispositivos Corporativos

Desplegar Chrome Enterprise Endpoint Verification para recopilar la postura del dispositivo.

```bash
# Deploy Endpoint Verification via Chrome policy (managed browsers)
# In Google Admin Console > Devices > Chrome > Apps & extensions
# Force-install: Endpoint Verification extension ID: callobklhcbilhphinckomhgkigmfocg

# Verify device inventory in Admin SDK
gcloud endpoint-verification list-endpoints \
  --filter="deviceType=CHROME_BROWSER" \
  --format="table(deviceId, osVersion, isCompliant, encryptionStatus)"

# Create device trust connector for third-party EDR signals
gcloud beyondcorp app connections create crowdstrike-connector \
  --project=PROJECT_ID \
  --location=global \
  --application-endpoint=host=crowdstrike-api.internal:443,port=443 \
  --type=TCP_PROXY_TUNNEL \
  --connectors=projects/PROJECT_ID/locations/us-central1/connectors/connector-1

# List enrolled devices and their compliance status
gcloud alpha devices list --format="table(name,deviceType,complianceState)"
```

### Paso 5: Implementar Protección contra Amenazas BeyondCorp Enterprise

Habilitar filtrado de URL, escaneo de malware y DLP para usuarios de Chrome Enterprise.

```bash
# Configure Chrome Enterprise Premium threat protection rules
# In Google Admin Console > Security > Chrome Enterprise Premium

# Create a BeyondCorp Enterprise connector for on-prem apps
gcloud beyondcorp app connectors create onprem-connector \
  --project=PROJECT_ID \
  --location=us-central1 \
  --display-name="On-Premises App Connector"

gcloud beyondcorp app connections create hr-portal \
  --project=PROJECT_ID \
  --location=us-central1 \
  --application-endpoint=host=hr.internal.company.com,port=443 \
  --type=TCP_PROXY_TUNNEL \
  --connectors=projects/PROJECT_ID/locations/us-central1/connectors/onprem-connector

# Enable security investigation tool for access anomaly detection
gcloud logging read '
  resource.type="iap_tunnel"
  jsonPayload.decision="DENY"
  timestamp >= "2026-02-22T00:00:00Z"
' --project=PROJECT_ID --format=json --limit=100
```

### Paso 6: Monitorear y Auditar Decisiones de Acceso de BeyondCorp

Configurar registro y alertas integrales para la aplicación de políticas Zero Trust.

```bash
# Create a log sink for IAP access decisions
gcloud logging sinks create iap-access-audit \
  --destination=bigquery.googleapis.com/projects/PROJECT_ID/datasets/beyondcorp_audit \
  --log-filter='resource.type="iap_tunnel" OR resource.type="gce_backend_service"'

# Query BigQuery for access pattern analysis
bq query --use_legacy_sql=false '
SELECT
  protopayload_auditlog.authenticationInfo.principalEmail AS user,
  resource.labels.backend_service_name AS application,
  JSON_EXTRACT_SCALAR(protopayload_auditlog.requestMetadata.callerSuppliedUserAgent, "$") AS device,
  protopayload_auditlog.status.code AS decision_code,
  COUNT(*) AS request_count
FROM `PROJECT_ID.beyondcorp_audit.cloudaudit_googleapis_com_data_access`
WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 24 HOUR)
GROUP BY user, application, device, decision_code
ORDER BY request_count DESC
LIMIT 50
'

# Create an alert policy for repeated access denials
gcloud alpha monitoring policies create \
  --display-name="BeyondCorp Repeated Access Denials" \
  --condition-display-name="High denial rate" \
  --condition-filter='resource.type="iap_tunnel" AND jsonPayload.decision="DENY"' \
  --condition-threshold-value=10 \
  --condition-threshold-duration=300s \
  --notification-channels=projects/PROJECT_ID/notificationChannels/CHANNEL_ID
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| BeyondCorp | Marco de seguridad Zero Trust de Google que traslada los controles de acceso desde el perímetro de red a la verificación por solicitud de identidad y dispositivo |
| Identity-Aware Proxy (IAP) | Servicio de Google Cloud que intercepta solicitudes HTTP y verifica identidad del usuario y contexto del dispositivo antes de reenviarlas a aplicaciones backend |
| Access Context Manager | Servicio de GCP que define políticas granulares de control de acceso basado en atributos usando niveles de acceso y perímetros de servicio |
| Endpoint Verification | Extensión de Chrome Enterprise que recopila atributos del dispositivo (versión de SO, cifrado, bloqueo de pantalla) para evaluar niveles de acceso |
| Niveles de Acceso | Condiciones nombradas en Access Context Manager que definen requisitos mínimos (postura del dispositivo, rango IP, geografía) para acceder a recursos |
| Chrome Enterprise Premium | Oferta comercial de BeyondCorp de Google que proporciona protección contra amenazas, filtrado URL, DLP y evaluación continua de acceso |

## Herramientas y Sistemas

- **Google Cloud IAP**: Proxy inverso consciente de la identidad que aplica autenticación y autorización por solicitud para aplicaciones alojadas en GCP
- **Access Context Manager**: Motor de políticas que define niveles de acceso basados en atributos de dispositivo, rangos IP y ubicaciones geográficas
- **Chrome Enterprise Premium**: Capacidades extendidas de BeyondCorp que incluyen protección contra amenazas en tiempo real y prevención de pérdida de datos
- **Endpoint Verification**: Agente de recopilación de postura de dispositivo desplegado como extensión de Chrome en todos los endpoints corporativos
- **BeyondCorp Enterprise Connectors**: Conectores de túnel seguro que habilitan la protección IAP para aplicaciones locales
- **Cloud Audit Logs**: Registros de auditoría inmutables de todas las decisiones de acceso IAP para cumplimiento y análisis forense

## Escenarios Comunes

### Escenario: Migrar Más de 50 Aplicaciones Internas de VPN a BeyondCorp

**Contexto**: Una empresa tecnológica con 3,000 empleados usa Cisco AnyConnect VPN para acceder a aplicaciones internas. La VPN introduce latencia, crea un punto único de fallo y otorga acceso excesivo a la red tras la autenticación.

**Enfoque**:
1. Inventariar las más de 50 aplicaciones y categorizarlas por alojamiento (GCP, local, SaaS) y protocolo (HTTPS, TCP, SSH)
2. Desplegar Endpoint Verification en todos los dispositivos corporativos y establecer datos base de postura durante 2 semanas
3. Crear niveles de acceso en Access Context Manager: corporate-managed, contractor-device, high-trust
4. Habilitar IAP primero en aplicaciones HTTPS alojadas en GCP (App Engine, Cloud Run, servicios GKE)
5. Desplegar conectores BeyondCorp Enterprise para aplicaciones locales
6. Migrar usuarios en 3 fases: TI/Ingeniería (semana 1-2), Personal general (semana 3-4), Ejecutivos/Finanzas (semana 5-6)
7. Configurar políticas de reautenticación: 8 horas para apps generales, 1 hora para sistemas financieros
8. Configurar pipeline de auditoría en BigQuery para monitoreo continuo y detección de anomalías
9. Descomisionar la VPN tras un período de operación paralela de 30 días

**Errores Comunes**: Algunas aplicaciones heredadas pueden no admitir proxy HTTPS y requerir modo túnel TCP. La inscripción de dispositivos lleva tiempo; planificar un período de incorporación de 2 semanas antes de exigir postura del dispositivo. Se deben crear y probar cuentas de emergencia (break-glass) con niveles de acceso omitidos ante interrupciones del proveedor de identidad.

## Formato de Salida

```
BeyondCorp Zero Trust Implementation Report
==================================================
Organization: TechCorp Inc.
Implementation Date: 2026-02-23
Migration Phase: Phase 2 of 3

ACCESS ARCHITECTURE:
  Identity Provider: Google Workspace
  Access Proxy: Google Cloud IAP
  Device Management: Chrome Enterprise + Endpoint Verification
  Threat Protection: Chrome Enterprise Premium
  On-Prem Connector: BeyondCorp Enterprise Connector (3 instances)

ACCESS LEVEL COVERAGE:
  Access Level: corporate-managed
    Devices enrolled:              2,847 / 3,000 (94.9%)
    Compliant devices:             2,712 / 2,847 (95.3%)
  Access Level: high-trust
    Devices enrolled:              312 / 350 (89.1%)
    Compliant devices:             298 / 312 (95.5%)

APPLICATION MIGRATION:
  GCP HTTPS apps (IAP-protected):  32 / 35 (91.4%)
  On-prem apps (via connector):    12 / 15 (80.0%)
  SaaS apps (via SAML/OIDC):       8 / 8 (100%)
  Total migrated:                  52 / 58 (89.7%)

SECURITY METRICS (last 30 days):
  Total access requests:           1,247,832
  Denied by IAP policy:            3,412 (0.27%)
  Denied by access level:          1,208 (0.10%)
  Re-authentication triggered:     45,219
  Anomalous access patterns:       12 (investigated)
  VPN-related incidents (before):  8/month
  BeyondCorp incidents (after):    1/month

VPN DECOMMISSION STATUS:
  Parallel operation remaining:    14 days
  Users still on VPN:              148 (5%)
  Planned decommission:            2026-03-15
```
