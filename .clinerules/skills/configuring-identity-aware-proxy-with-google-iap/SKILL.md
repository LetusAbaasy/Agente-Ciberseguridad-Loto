---
name: configurando-identity-aware-proxy-con-google-iap
description: 'Configura el Identity-Aware Proxy (IAP) de Google Cloud mediante gcloud para aplicar verificación de identidad por solicitud en Compute Engine, App Engine, Cloud Run y GKE, incluyendo asignaciones IAM, niveles de acceso de Access Context Manager, configuración de sesiones/reautenticación y acceso programático con cuentas de servicio. Úsalo cuando reemplaces el acceso VPN con acceso basado en identidad a backends de GCP o al configurar políticas cero confianza contextualizadas para servicios de Google Cloud.

  '
domain: cybersecurity
subdomain: zero-trust-architecture
tags:
- google-iap
- identity-aware-proxy
- gcp
- zero-trust
- access-context-manager
- cloud-run
- app-engine
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1078.004
- T1133
- T1021.007
mitre_f3:
  tactics:
  - initial-access
  - positioning
  techniques:
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
  - id: F1004
    name: Access with Stolen Session Cookie
    tactic: initial-access
    source: f3
  - id: T1550.001
    name: 'Use Alternate Authentication Material: Application Access Token'
    tactic: initial-access
    source: attack
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
---

# Configuración del Identity-Aware Proxy con Google IAP

## Cuándo Usarlo

- Cuando se protejan aplicaciones de Google Cloud (App Engine, Cloud Run, GKE, Compute Engine) con acceso basado en identidad
- Cuando se implementen políticas de acceso contextualizadas que requieran verificación de postura del dispositivo y ubicación
- Cuando se proporcione acceso seguro a herramientas internas sin necesidad de VPN ni exposición de IPs públicas
- Cuando se precise autenticación y autorización por solicitud para aplicaciones web y servicios TCP
- Cuando se configure el acceso programático a recursos protegidos por IAP mediante cuentas de servicio

**No usar** para aplicaciones no HTTP que no puedan colocarse detrás de un balanceador HTTPS, para aplicaciones públicas que requieran acceso sin autenticación o cuando las aplicaciones manejen su propia autenticación y el IAP conflicte con flujos existentes.

## Requisitos Previos

- Proyecto de Google Cloud con facturación habilitada
- API de IAP habilitada (`gcloud services enable iap.googleapis.com`)
- Aplicación desplegada detrás de un Balanceador HTTPS, App Engine o Cloud Run
- Cloud Identity o Google Workspace para gestión de usuarios
- API de Access Context Manager habilitada para niveles de acceso
- Pantalla de consentimiento OAuth configurada para el proyecto

## Flujo de Trabajo

### Paso 1: Habilitar IAP en Servicios Backend

Configura IAP para diferentes plataformas de cálculo de GCP.

```bash
# Enable required APIs
gcloud services enable iap.googleapis.com
gcloud services enable accesscontextmanager.googleapis.com

# Create OAuth consent screen
gcloud iap oauth-brands create \
  --application_title="Internal Applications" \
  --support_email=security@company.com

# Create OAuth client
gcloud iap oauth-clients create \
  projects/PROJECT_ID/brands/BRAND_ID \
  --display_name="IAP Web Client"

# === Enable IAP on Compute Engine Backend Service ===
gcloud compute backend-services update my-backend-service \
  --iap=enabled,oauth2-client-id=CLIENT_ID,oauth2-client-secret=CLIENT_SECRET \
  --global

# === Enable IAP on App Engine ===
gcloud iap web enable \
  --resource-type=app-engine \
  --oauth2-client-id=CLIENT_ID \
  --oauth2-client-secret=CLIENT_SECRET

# === Enable IAP on Cloud Run ===
# First grant IAP service account the Cloud Run Invoker role
gcloud run services add-iam-policy-binding my-service \
  --member="serviceAccount:service-PROJECT_NUM@gcp-sa-iap.iam.gserviceaccount.com" \
  --role="roles/run.invoker" \
  --region=us-central1

# Enable IAP on the Cloud Run backend service
gcloud compute backend-services update my-cloud-run-backend \
  --iap=enabled,oauth2-client-id=CLIENT_ID,oauth2-client-secret=CLIENT_SECRET \
  --global

# === Enable IAP TCP Forwarding for SSH/RDP ===
# No load balancer needed - uses IAP tunnel
gcloud compute instances add-iam-policy-binding my-vm \
  --member="group:developers@company.com" \
  --role="roles/iap.tunnelResourceAccessor" \
  --zone=us-central1-a

# SSH through IAP tunnel
gcloud compute ssh my-vm --zone=us-central1-a --tunnel-through-iap

# RDP through IAP tunnel
gcloud compute start-iap-tunnel my-windows-vm 3389 \
  --local-host-port=localhost:3390 \
  --zone=us-central1-a
```

### Paso 2: Configurar Asignaciones IAM para Control de Acceso

Otorga acceso a usuarios y grupos específicos con condiciones opcionales de nivel de acceso.

```bash
# Grant basic access to a group
gcloud iap web add-iam-policy-binding \
  --resource-type=backend-services \
  --service=my-backend-service \
  --member="group:engineering@company.com" \
  --role="roles/iap.httpsResourceAccessor"

# Grant access with access level condition
gcloud iap web add-iam-policy-binding \
  --resource-type=backend-services \
  --service=finance-app \
  --member="group:finance@company.com" \
  --role="roles/iap.httpsResourceAccessor" \
  --condition='expression=request.auth.access_levels.exists(x, x == "accessPolicies/POLICY_ID/accessLevels/corporate-device"),title=RequireCorporateDevice,description=Requires managed corporate device'

# Grant access only during business hours
gcloud iap web add-iam-policy-binding \
  --resource-type=backend-services \
  --service=admin-console \
  --member="group:admins@company.com" \
  --role="roles/iap.httpsResourceAccessor" \
  --condition='expression=request.time.getHours("America/New_York") >= 8 && request.time.getHours("America/New_York") <= 18 && request.time.getDayOfWeek("America/New_York") >= 1 && request.time.getDayOfWeek("America/New_York") <= 5,title=BusinessHoursOnly'

# Grant access to a specific URL path
gcloud iap web add-iam-policy-binding \
  --resource-type=backend-services \
  --service=internal-api \
  --member="group:api-consumers@company.com" \
  --role="roles/iap.httpsResourceAccessor" \
  --condition='expression=request.path.startsWith("/api/v2/"),title=APIv2Access'
```

### Paso 3: Crear Niveles de Acceso con Access Context Manager

Define requisitos basados en contexto utilizando atributos del dispositivo y condiciones de red.

```bash
# Create access level requiring encrypted corporate device
cat > managed-device.yaml << 'EOF'
- devicePolicy:
    allowedEncryptionStatuses:
      - ENCRYPTED
    osConstraints:
      - osType: DESKTOP_WINDOWS
        minimumVersion: "10.0.19045"
      - osType: DESKTOP_MAC
        minimumVersion: "14.0"
      - osType: DESKTOP_CHROME_OS
    requireScreenlock: true
    requireAdminApproval: true
    allowedDeviceManagementLevels:
      - ADVANCED
EOF

gcloud access-context-manager levels create managed-device \
  --policy=POLICY_ID \
  --title="Managed Device" \
  --basic-level-spec=managed-device.yaml

# Create access level for corporate network
cat > corp-network.yaml << 'EOF'
- ipSubnetworks:
    - "203.0.113.0/24"
    - "198.51.100.0/24"
  regions:
    - US
    - GB
EOF

gcloud access-context-manager levels create corp-network \
  --policy=POLICY_ID \
  --title="Corporate Network" \
  --basic-level-spec=corp-network.yaml

# Create custom access level using CEL for complex logic
cat > high-trust.yaml << 'EOF'
expression: >
  device.encryption_status == DeviceEncryptionStatus.ENCRYPTED &&
  device.is_admin_approved_device == true &&
  (
    origin.ip in ["203.0.113.0/24"] ||
    device.os_type == OsType.DESKTOP_CHROME_OS
  ) &&
  request.auth.claims.hd == "company.com"
EOF

gcloud access-context-manager levels create high-trust \
  --policy=POLICY_ID \
  --title="High Trust" \
  --custom-level-spec=high-trust.yaml
```

### Paso 4: Configurar Ajustes de Sesión y Reautenticación

Establece duración de sesión y políticas de reautenticación por aplicación.

```bash
# Configure re-authentication for a backend service
# Requires login every 4 hours for sensitive apps
gcloud iap settings set \
  --project=PROJECT_ID \
  --resource-type=compute \
  --service=finance-app \
  reauthSettings.method=LOGIN \
  reauthSettings.maxAge=14400s \
  reauthSettings.policyType=MINIMUM

# Configure session settings for App Engine
gcloud iap settings set \
  --project=PROJECT_ID \
  --resource-type=app-engine \
  reauthSettings.method=SECURE_KEY \
  reauthSettings.maxAge=3600s \
  reauthSettings.policyType=MINIMUM

# View current IAP settings
gcloud iap settings get \
  --project=PROJECT_ID \
  --resource-type=compute \
  --service=finance-app
```

### Paso 5: Configurar Acceso Programático para Cuentas de Servicio

Habilita comunicación servicio-a-servicio a través de puntos finales protegidos por IAP.

```python
#!/usr/bin/env python3
"""Access IAP-protected resource using service account credentials."""

import google.auth
import google.auth.transport.requests
from google.auth import impersonated_credentials
import requests as req

IAP_CLIENT_ID = "YOUR_IAP_OAUTH_CLIENT_ID.apps.googleusercontent.com"
IAP_URL = "https://my-app.company.com/api/data"

def access_iap_resource():
    # Get default credentials (works with service account key or workload identity)
    credentials, project = google.auth.default()

    # Create IAP-authenticated request
    authed_session = google.auth.transport.requests.AuthorizedSession(
        credentials,
        target_audience=IAP_CLIENT_ID
    )

    # Make request to IAP-protected resource
    response = authed_session.get(IAP_URL)
    print(f"Status: {response.status_code}")
    print(f"Response: {response.text[:500]}")

    return response

if __name__ == "__main__":
    access_iap_resource()
```

### Paso 6: Configurar Registro y Monitoreo de Auditoría

Configura registro de todas las decisiones de acceso de IAP.

```bash
# Enable data access audit logs for IAP
gcloud projects get-iam-policy PROJECT_ID --format=json > policy.json

# Add IAP audit config to policy.json:
# {
#   "service": "iap.googleapis.com",
#   "auditLogConfigs": [
#     {"logType": "ADMIN_READ"},
#     {"logType": "DATA_READ"},
#     {"logType": "DATA_WRITE"}
#   ]
# }

gcloud projects set-iam-policy PROJECT_ID policy.json

# Create log-based metric for denied access
gcloud logging metrics create iap-denied-access \
  --description="Count of IAP access denials" \
  --log-filter='resource.type="gce_backend_service" AND protoPayload.status.code=16'

# Create alerting policy for high denial rates
gcloud alpha monitoring policies create \
  --display-name="IAP High Denial Rate" \
  --condition-display-name="Denied access > 50 in 5 min" \
  --condition-filter='metric.type="logging.googleapis.com/user/iap-denied-access"' \
  --condition-threshold-value=50 \
  --condition-threshold-duration=300s \
  --notification-channels=projects/PROJECT_ID/notificationChannels/CHANNEL_ID

# Query IAP access logs
gcloud logging read '
  resource.type="gce_backend_service"
  protoPayload.serviceName="iap.googleapis.com"
  timestamp >= "2026-02-22T00:00:00Z"
' --project=PROJECT_ID --format='table(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.status.code,resource.labels.backend_service_name)' --limit=50
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Identity-Aware Proxy | Servicio de GCP que intercepta solicitudes web y conexiones TCP, autentica usuarios y evalúa políticas de acceso antes de enrutar a servicios backend |
| Backend Service | Componente del balanceador de carga de GCP que protege IAP; puede servir instancias de Compute Engine, pods de GKE, servicios de Cloud Run o App Engine |
| IAP Tunnel | Túnel TCP seguro a través de IAP que permite acceso SSH, RDP y otros servicios TCP a VMs sin IPs públicas ni VPN |
| OAuth Consent Screen | Configuración de GCP que especifica el nombre de la aplicación y correo de soporte mostrado a usuarios durante autenticación de IAP |
| Access Level | Condición nombrada en Access Context Manager evaluada durante autorización de IAP (postura del dispositivo, IP, geografía) |
| Reautenticación | Función de IAP que requiere al usuario probar su identidad nuevamente después de una duración configurable de sesión |

## Herramientas y Sistemas

- **Google Cloud IAP**: Proxy inverso basado en identidad para aplicaciones y servicios TCP de GCP
- **Access Context Manager**: Define niveles de acceso basados en atributos del dispositivo, red y geográficos
- **gcloud CLI**: Herramienta de línea de comandos para configurar IAP, niveles de acceso e asignaciones IAM
- **IAP TCP Forwarding**: Acceso mediante túnel a VMs para SSH/RDP sin IPs públicas
- **Cloud Audit Logs**: Registros inmutables de todas las decisiones de acceso de IAP para cumplimiento
- **Endpoint Verification**: Extensión de Chrome que recopila atributos del dispositivo para evaluación de niveles de acceso

## Escenarios Comunes

### Escenario: Proteger 15 Servicios Internos de GCP con IAP

**Contexto**: Una empresa de comercio electrónico ejecuta 15 servicios internos en GKE y Cloud Run (paneles administrativos, APIs internas, herramientas de monitoreo). Actualmente, estos servicios están protegidos solo por VPN y reglas de firewall, creando acceso excesivo a nivel de red.

**Enfoque**:
1. Desplegar todos los servicios detrás de un Balanceador HTTPS con certificados SSL gestionados
2. Habilitar IAP en cada servicio backend con clientes OAuth específicos por servicio
3. Crear asignaciones IAM que mapeen grupos de Google a servicios específicos (grupo administrativo → panel administrativo, ingeniería → monitoreo)
4. Definir niveles de acceso: dispositivo gestionado (cifrado + bloqueo de pantalla), red corporativa (rangos IP de oficina)
5. Aplicar nivel de acceso "dispositivo gestionado" al panel administrativo y herramientas financieras
6. Configurar túneles TCP de IAP para acceso SSH a nodos de GKE (reemplazando host bastión SSH)
7. Establecer reautenticación en 4 horas para herramientas administrativas, 8 horas para monitoreo
8. Configurar Cloud Audit Logs y crear alertas por denegaciones repetidas

**Errores comunes**: IAP añade 10-50ms de latencia por solicitud; prueba el rendimiento de la aplicación. Conexiones WebSocket a través de IAP requieren configuración específica del servicio backend. Llamadas servicio-a-servicio dentro de GKE deben bypassar IAP usando service mesh interno, no puntos finales externos de IAP. Acceso de emergencia debe usar una asignación IAM separada sin condiciones de nivel de acceso.

## Formato de Salida

```
Google Cloud IAP Configuration Report
==================================================
Project: ecommerce-internal
Report Date: 2026-02-23

IAP-PROTECTED SERVICES:
  Backend Services:     12
  App Engine:            1
  Cloud Run:             2
  IAP TCP Tunnels:       4 (SSH access)
  Total:                19

ACCESS CONTROL:
  IAM Bindings:         34
  With Access Levels:   18 (52.9%)
  Access Levels:         3 (managed-device, corp-network, high-trust)

SESSION POLICIES:
  Admin tools:          4h re-auth (SECURE_KEY)
  Sensitive apps:       4h re-auth (LOGIN)
  General tools:        8h re-auth (LOGIN)

ACCESS LOGS (last 24h):
  Total requests:       23,456
  Authenticated:        23,289 (99.3%)
  Denied by IAM:           112
  Denied by access level:   55
  Unique users:            134
```