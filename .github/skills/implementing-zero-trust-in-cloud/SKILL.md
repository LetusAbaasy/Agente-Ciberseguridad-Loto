---
name: implementacion-de-zero-trust-en-la-nube
description: Guía la implementación de zero trust en AWS, Azure y GCP conforme a NIST SP 800-207 y los principios de BeyondCorp, cubriendo acceso centrado en identidad, microsegmentación, verificación continua, evaluación de confianza en dispositivos y despliegue de Identity-Aware Proxy. Úsese al migrar de seguridad perimetral a acceso centrado en identidad, eliminar la dependencia de VPN o diseñar microsegmentación para cargas de trabajo multinube.
domain: cybersecurity
subdomain: cloud-security
tags:
- zero-trust
- beyondcorp
- proxy-consciente-de-identidad
- microsegmentacion
- verificacion-continua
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
---


# Implementación de Zero Trust en la Nube

## Cuándo utilizarlo

- Al migrar de la seguridad tradicional basada en perímetro a controles de acceso centrados en identidad
- Al eliminar dependencias de VPN para el acceso de fuerza laboral remota a aplicaciones en la nube
- Al implementar verificación continua para cada solicitud de acceso sin importar la ubicación de red
- Al diseñar estrategias de microsegmentación para cargas de trabajo multinube
- Cuando los requisitos regulatorios exigen adoptar una arquitectura zero trust (mandatos federales, directrices NIST)

**No utilizar** para un simple reemplazo de VPN sin cambios arquitectónicos más amplios, para la gestión aislada de reglas de firewall de red (consulta segmentación de red en la nube) ni para la configuración inicial del proveedor de identidad (consulta gestión de identidad en la nube con Okta).

## Requisitos previos

- Proveedor de identidad compatible con integración OIDC/SAML (Okta, Azure AD, Google Workspace)
- Solución de gestión de dispositivos para evaluación de confianza en endpoints (Intune, Jamf, Google Endpoint Verification)
- Cargas de trabajo en la nube accesibles vía HTTPS con balanceador de carga o infraestructura de proxy inverso
- Plataforma SIEM para monitoreo continuo de decisiones de acceso y detección de anomalías

## Flujo de trabajo

### Paso 1: Definir Principios y Arquitectura Zero Trust

Establece los principios fundamentales siguiendo NIST SP 800-207: nunca confiar, siempre verificar. Cada solicitud de acceso debe estar autenticada, autorizada y cifrada independientemente de su origen.

```
Zero Trust Architecture Components:
+-------------------------------------------------------------------+
|                        Policy Decision Point                       |
|  +-------------------+  +------------------+  +-----------------+ |
|  | Identity Provider |  | Device Trust     |  | Risk Engine     | |
|  | (Okta/Azure AD)   |  | (Intune/Jamf)    |  | (Continuous)    | |
|  +-------------------+  +------------------+  +-----------------+ |
+-------------------------------------------------------------------+
                              |
                    +--------------------+
                    | Policy Enforcement |
                    | Point (IAP/Proxy)  |
                    +--------------------+
                              |
          +-------------------+-------------------+
          |                   |                   |
    +----------+        +----------+        +----------+
    | App A    |        | App B    |        | App C    |
    | (AWS)    |        | (Azure)  |        | (GCP)    |
    +----------+        +----------+        +----------+
```

### Paso 2: Desplegar Identity-Aware Proxy

Configura Identity-Aware Proxy (IAP) para aplicar decisiones de acceso basadas en identidad y contexto antes de que las solicitudes alcancen las aplicaciones. Elimina el acceso directo de red a los backends de las aplicaciones.

```bash
# GCP: Enable Identity-Aware Proxy for a backend service
gcloud services enable iap.googleapis.com

# Configure IAP for an App Engine application
gcloud iap web enable --resource-type=app-engine

# Set IAP access policy requiring specific user group
gcloud iap web add-iam-policy-binding \
  --resource-type=app-engine \
  --member="group:engineering@company.com" \
  --role="roles/iap.httpsResourceAccessor"

# Create Access Level requiring corporate device and MFA
gcloud access-context-manager levels create corporate-device \
  --title="Corporate Device with MFA" \
  --basic-level-spec='{
    "conditions": [
      {
        "devicePolicy": {
          "requireScreenlock": true,
          "allowedEncryptionStatuses": ["ENCRYPTED"],
          "osConstraints": [
            {"osType": "DESKTOP_CHROME_OS", "minimumVersion": "100.0"},
            {"osType": "DESKTOP_MAC", "minimumVersion": "12.0"},
            {"osType": "DESKTOP_WINDOWS", "minimumVersion": "10.0.19041"}
          ]
        },
        "requiredAccessLevels": ["accessPolicies/POLICY_ID/accessLevels/require-mfa"]
      }
    ]
  }'
```

```bash
# AWS: Configure AWS Verified Access for zero trust application access
aws ec2 create-verified-access-instance \
  --description "Zero Trust Access Instance"

aws ec2 create-verified-access-trust-provider \
  --trust-provider-type user \
  --user-trust-provider-type oidc \
  --oidc-options '{
    "Issuer": "https://company.okta.com/oauth2/default",
    "AuthorizationEndpoint": "https://company.okta.com/oauth2/default/v1/authorize",
    "TokenEndpoint": "https://company.okta.com/oauth2/default/v1/token",
    "UserInfoEndpoint": "https://company.okta.com/oauth2/default/v1/userinfo",
    "ClientId": "verified-access-client-id",
    "ClientSecret": "verified-access-client-secret",
    "Scope": "openid profile groups"
  }'
```

### Paso 3: Implementar Verificación Continua

Configura evaluación de riesgos en tiempo real que examine cada solicitud de acceso según identidad, postura del dispositivo, ubicación, patrones de comportamiento y señales de inteligencia de amenazas.

```yaml
# Azure Conditional Access Policy (JSON representation)
{
  "displayName": "Zero Trust - Require MFA and Compliant Device",
  "state": "enabled",
  "conditions": {
    "users": {"includeUsers": ["All"]},
    "applications": {"includeApplications": ["All"]},
    "locations": {
      "includeLocations": ["All"],
      "excludeLocations": ["AllTrusted"]
    },
    "signInRiskLevels": ["medium", "high"],
    "deviceStates": {
      "includeStates": ["All"],
      "excludeStates": ["Compliant", "DomainJoined"]
    }
  },
  "grantControls": {
    "operator": "AND",
    "builtInControls": [
      "mfa",
      "compliantDevice"
    ]
  },
  "sessionControls": {
    "signInFrequency": {"value": 4, "type": "hours"},
    "persistentBrowser": {"mode": "never"}
  }
}
```

### Paso 4: Aplicar Microsegmentación

Aplica zero trust a nivel de red segmentando las cargas de trabajo en la nube en zonas aisladas con reglas explícitas de permiso para cada ruta de comunicación.

```bash
# AWS: Create isolated VPC with no default routes
aws ec2 create-vpc --cidr-block 10.100.0.0/16 --no-amazon-provided-ipv6-cidr-block

# Create security groups implementing micro-segmentation
aws ec2 create-security-group \
  --group-name web-tier-sg \
  --description "Web tier - accepts traffic from ALB only" \
  --vpc-id vpc-abc123

aws ec2 authorize-security-group-ingress \
  --group-id sg-web123 \
  --protocol tcp --port 8080 \
  --source-group sg-alb123

aws ec2 create-security-group \
  --group-name app-tier-sg \
  --description "App tier - accepts traffic from web tier only"

aws ec2 authorize-security-group-ingress \
  --group-id sg-app123 \
  --protocol tcp --port 8443 \
  --source-group sg-web123
```

### Paso 5: Implementar Evaluación de Confianza en Dispositivos

Integra verificación de endpoints para evaluar la postura de seguridad del dispositivo antes de conceder acceso. Exige cifrado, parches de SO y protección de endpoints.

```bash
# Google Endpoint Verification with BeyondCorp
gcloud access-context-manager levels create managed-device \
  --title="Managed and Encrypted Device" \
  --basic-level-spec='{
    "conditions": [{
      "devicePolicy": {
        "requireScreenlock": true,
        "requireAdminApproval": true,
        "allowedEncryptionStatuses": ["ENCRYPTED"],
        "allowedDeviceManagementLevels": ["COMPLETE"]
      }
    }]
  }'

# Apply access level to IAP-protected resource
gcloud iap web set-iam-policy \
  --resource-type=backend-services \
  --service=web-app-backend \
  --condition='expression=accessPolicies/POLICY_ID/accessLevels/managed-device'
```

### Paso 6: Monitorear y Adaptar con Analítica Continua

Despliega registro y analítica para monitorear todas las decisiones de acceso, detectar anomalías y refinar continuamente las políticas zero trust según patrones reales de uso.

```bash
# Export IAP access logs to BigQuery for analysis
gcloud logging sinks create iap-access-logs \
  bigquery.googleapis.com/projects/my-project/datasets/security_logs \
  --log-filter='resource.type="gce_backend_service" AND protoPayload.serviceName="iap.googleapis.com"'

# AWS Verified Access logs to CloudWatch
aws ec2 modify-verified-access-instance-logging-configuration \
  --verified-access-instance-id vai-abc123 \
  --access-logs '{
    "CloudWatchLogs": {"Enabled": true, "LogGroup": "/aws/verified-access/logs"},
    "S3": {"Enabled": true, "BucketName": "verified-access-logs"}
  }'
```

## Conceptos clave

| Término | Definición |
|------|------------|
| Zero Trust | Modelo de seguridad que elimina la confianza implícita exigiendo autenticación, autorización y cifrado continuos para cada solicitud de acceso |
| BeyondCorp | Implementación de zero trust de Google que traslada los controles de acceso desde el perímetro de red hacia usuarios y dispositivos individuales |
| Proxy Consciente de Identidad | Proxy inverso que verifica identidad del usuario y contexto antes de reenviar solicitudes a las aplicaciones backend, reemplazando el acceso VPN |
| Verificación Continua | Evaluación en tiempo real de identidad, postura del dispositivo, ubicación y comportamiento para cada solicitud, no solo al autenticar inicialmente |
| Confianza en Dispositivos | Evaluación de la postura de seguridad del endpoint incluyendo estado de cifrado, versión de SO, nivel de parches y cumplimiento MDM antes de conceder acceso |
| NIST SP 800-207 | Publicación del National Institute of Standards and Technology que define los principios y modelos de despliegue de arquitectura zero trust |
| Access Context Manager | Servicio de GCP para definir políticas de acceso condicional basadas en atributos del dispositivo, rangos IP y propiedades de identidad |
| AWS Verified Access | Servicio de AWS que proporciona acceso zero trust a aplicaciones basado en identidad y señales de confianza del dispositivo sin VPN |

## Herramientas y Sistemas

- **Google BeyondCorp Enterprise**: Plataforma integral zero trust con Identity-Aware Proxy, Access Context Manager y Endpoint Verification
- **AWS Verified Access**: Servicio de acceso zero trust a aplicaciones integrado con proveedores de identidad y confianza en dispositivos
- **Azure Conditional Access**: Motor de políticas que aplica controles basados en identidad, dispositivo, ubicación y riesgo para aplicaciones de Azure AD
- **Zscaler Private Access**: Plataforma de acceso de red zero trust que reemplaza la VPN con acceso basado en identidad y contexto
- **Cloudflare Access**: Proxy zero trust para asegurar aplicaciones internas con verificación de identidad y postura del dispositivo

## Escenarios comunes

### Escenario: Eliminación de VPN para Acceso Remoto de Ingeniería

**Contexto**: Una organización cuenta con 500 ingenieros que acceden a herramientas internas mediante VPN. El concentrador VPN es un punto único de fallo y los incidentes recientes de robo de credenciales demostraron que el acceso VPN otorga capacidad excesiva de movimiento lateral.

**Enfoque**:
1. Inventaría todas las aplicaciones internas accedidas por VPN y clasifícalas por nivel de sensibilidad
2. Despliega Identity-Aware Proxy (GCP) o Verified Access (AWS) frente a cada aplicación
3. Configura integración OIDC con el proveedor de identidad corporativo exigiendo MFA para todo acceso
4. Implementa políticas de confianza en dispositivos que exijan equipos cifrados con parches de SO actuales y protección de endpoints
5. Habilita evaluación continua de sesión con reautenticación cada 4 horas para aplicaciones sensibles
6. Migra gradualmente a los equipos de VPN a IAP, monitoreando fallos de acceso y ajustando políticas
7. Desmantela la VPN tras alcanzar el 100 % de migración y completar 30 días de operación en paralelo

**Errores comunes**: Desplegar zero trust sin gestión de dispositivos bloquea a usuarios legítimos con equipos personales. Establecer intervalos de reautenticación demasiado cortos interrumpe la productividad de los desarrolladores con solicitudes excesivas de inicio de sesión.

## Formato de salida

```
Zero Trust Architecture Assessment Report
===========================================
Organization: Acme Corp
Cloud Providers: AWS, Azure, GCP
Assessment Date: 2025-02-23

MATURITY LEVEL: Level 2 (Advanced) - NIST ZTA Maturity Model

IDENTITY PILLAR:
  MFA Enforcement: 98% of users (target: 100%)
  Phishing-Resistant MFA: 34% (target: 80%)
  SSO Coverage: 87% of applications
  Conditional Access Policies: 12 active policies

DEVICE PILLAR:
  MDM Enrollment: 92% of corporate devices
  Encryption Enforcement: 95%
  OS Patch Compliance: 78% (30-day window)
  Endpoint Protection: 96%

NETWORK PILLAR:
  VPN Dependency: 3 applications remaining (target: 0)
  IAP-Protected Applications: 47/50
  Micro-Segmented Workloads: 65%
  East-West Traffic Encryption: 40% (mTLS adoption)

APPLICATION PILLAR:
  Applications Behind Zero Trust Proxy: 94%
  Session Re-Authentication: Configured for 85% of apps
  Runtime Access Logging: 100%

RECOMMENDATIONS:
  1. [HIGH] Migrate remaining 3 VPN-dependent apps to IAP
  2. [HIGH] Increase phishing-resistant MFA to 80% within 6 months
  3. [MEDIUM] Expand micro-segmentation to remaining 35% of workloads
  4. [MEDIUM] Deploy service mesh for east-west mTLS encryption
```
