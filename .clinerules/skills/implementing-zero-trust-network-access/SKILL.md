---
name: implementacion-de-acceso-de-red-zero-trust
description: Configura Zero Trust Network Access (ZTNA) en AWS, Azure y GCP mediante proxies conscientes de la identidad, microsegmentación y verificación continua con políticas de acceso condicional, reemplazando el acceso basado en VPN por arquitecturas al estilo BeyondCorp. Úsese al sustituir el acceso remoto por VPN con controles basados en identidad, limitar el movimiento lateral mediante microsegmentación o exponer cargas de trabajo en la nube a usuarios autenticados sin exposición pública a Internet.
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-en-la-nube
- zero-trust
- ztna
- beyondcorp
- proxy-consciente-de-identidad
- microsegmentacion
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


# Implementación de Acceso de Red Zero Trust

## Cuándo utilizarlo

- Al reemplazar el acceso remoto tradicional basado en VPN con controles de acceso basados en identidad
- Al implementar microsegmentación para limitar el movimiento lateral dentro de redes en la nube
- Cuando el cumplimiento o la estrategia de seguridad exigen adoptar una arquitectura zero trust
- Al proporcionar acceso seguro a cargas de trabajo en la nube sin exponerlas a Internet público
- Al construir políticas de acceso conscientes del contexto basadas en identidad del usuario, salud del dispositivo y ubicación

**No utilizar** como reemplazo completo de los controles de seguridad de red (ZTNA complementa pero no reemplaza firewalls y ACLs de red), para proteger aplicaciones públicas expuestas a Internet (usa WAF) ni para acceso de dispositivos IoT donde la autenticación basada en identidad no sea viable.

## Requisitos previos

- Proveedor de identidad (Entra ID, Okta, Google Workspace) con aplicación de MFA
- Capacidades de red nativas de la nube (AWS PrivateLink, Azure Private Link, GCP IAP)
- Solución de gestión de dispositivos (Intune, Jamf, CrowdStrike) para evaluación de postura del dispositivo
- Service mesh o proxy zero trust (Cloudflare Access, Zscaler ZPA o IAP nativo en la nube)
- Registro centralizado para decisiones de acceso y aplicación de políticas

## Flujo de trabajo

### Paso 1: Desplegar GCP Identity-Aware Proxy (IAP) para Acceso a Aplicaciones

Configura IAP para proporcionar acceso autenticado a aplicaciones web sin VPN.

```bash
# Enable IAP API
gcloud services enable iap.googleapis.com

# Configure OAuth consent screen
gcloud iap oauth-brands create \
  --application_title="Corporate Apps" \
  --support_email=security@company.com

# Enable IAP on an App Engine application
gcloud iap web enable \
  --resource-type=app-engine \
  --oauth2-client-id=CLIENT_ID \
  --oauth2-client-secret=CLIENT_SECRET

# Enable IAP on a backend service (GCE/GKE)
gcloud compute backend-services update BACKEND_SERVICE \
  --iap=enabled,oauth2-client-id=CLIENT_ID,oauth2-client-secret=CLIENT_SECRET \
  --global

# Set IAP access policy (who can access)
gcloud iap web add-iam-policy-binding \
  --resource-type=app-engine \
  --member="group:engineering@company.com" \
  --role="roles/iap.httpsResourceAccessor"

# Configure access levels based on device and context
gcloud access-context-manager levels create corporate-device \
  --title="Corporate Managed Device" \
  --basic-level-spec=level-spec.yaml \
  --policy=POLICY_ID
```

### Paso 2: Implementar AWS Verified Access para Zero Trust

Despliega AWS Verified Access para ofrecer acceso basado en identidad a aplicaciones internas.

```bash
# Create a Verified Access trust provider (OIDC)
aws ec2 create-verified-access-trust-provider \
  --trust-provider-type user \
  --user-trust-provider-type oidc \
  --oidc-options '{
    "Issuer": "https://login.microsoftonline.com/TENANT_ID/v2.0",
    "AuthorizationEndpoint": "https://login.microsoftonline.com/TENANT_ID/oauth2/v2.0/authorize",
    "TokenEndpoint": "https://login.microsoftonline.com/TENANT_ID/oauth2/v2.0/token",
    "UserInfoEndpoint": "https://graph.microsoft.com/oidc/userinfo",
    "ClientId": "CLIENT_ID",
    "ClientSecret": "CLIENT_SECRET",
    "Scope": "openid profile email"
  }'

# Create a Verified Access instance
aws ec2 create-verified-access-instance \
  --description "Zero Trust Access Instance"

# Attach trust provider to instance
aws ec2 attach-verified-access-trust-provider \
  --verified-access-instance-id vai-INSTANCE_ID \
  --verified-access-trust-provider-id vatp-PROVIDER_ID

# Create a Verified Access group with policy
aws ec2 create-verified-access-group \
  --verified-access-instance-id vai-INSTANCE_ID \
  --policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": "*",
      "Action": "verified-access:AllowAccess",
      "Condition": {
        "StringEquals": {
          "verified-access:user/groups": "engineering"
        }
      }
    }]
  }'

# Create endpoint for an internal application
aws ec2 create-verified-access-endpoint \
  --verified-access-group-id vag-GROUP_ID \
  --endpoint-type load-balancer \
  --attachment-type vpc \
  --domain-certificate-arn arn:aws:acm:REGION:ACCOUNT:certificate/CERT_ID \
  --application-domain app.internal.company.com \
  --endpoint-domain-prefix app \
  --load-balancer-options '{
    "LoadBalancerArn": "arn:aws:elasticloadbalancing:REGION:ACCOUNT:loadbalancer/app/internal-app/xxx",
    "Port": 443,
    "Protocol": "https",
    "SubnetIds": ["subnet-xxx"]
  }'
```

### Paso 3: Configurar Azure Private Link y Acceso Condicional

Configura Azure Private Link para aislamiento de red y acceso condicional para controles basados en identidad.

```bash
# Create Private Endpoint for an Azure service
az network private-endpoint create \
  --name app-private-endpoint \
  --resource-group production-rg \
  --vnet-name production-vnet \
  --subnet private-endpoint-subnet \
  --private-connection-resource-id /subscriptions/SUB_ID/resourceGroups/RG/providers/Microsoft.Web/sites/internal-app \
  --group-ids sites \
  --connection-name app-connection

# Configure private DNS zone for the service
az network private-dns zone create \
  --resource-group production-rg \
  --name privatelink.azurewebsites.net

az network private-dns link vnet create \
  --resource-group production-rg \
  --zone-name privatelink.azurewebsites.net \
  --name production-link \
  --virtual-network production-vnet \
  --registration-enabled false
```

```powershell
# Create Conditional Access policy requiring compliant device + MFA
Connect-MgGraph -Scopes "Policy.ReadWrite.ConditionalAccess"

$params = @{
    DisplayName = "Zero Trust - Require MFA and Compliant Device"
    State = "enabled"
    Conditions = @{
        Applications = @{
            IncludeApplications = @("All")
        }
        Users = @{
            IncludeUsers = @("All")
            ExcludeGroups = @("BreakGlass-Group-ID")
        }
        Locations = @{
            IncludeLocations = @("All")
            ExcludeLocations = @("AllTrusted")
        }
    }
    GrantControls = @{
        Operator = "AND"
        BuiltInControls = @("mfa", "compliantDevice")
    }
    SessionControls = @{
        SignInFrequency = @{
            Value = 4
            Type = "hours"
            IsEnabled = $true
        }
    }
}

New-MgIdentityConditionalAccessPolicy -BodyParameter $params
```

### Paso 4: Implementar Microsegmentación con Políticas de Red

Despliega microsegmentación a nivel de red para complementar los controles de acceso basados en identidad.

```bash
# AWS: Create security groups for micro-segmentation
aws ec2 create-security-group \
  --group-name web-tier-sg \
  --description "Web tier - only HTTPS from ALB" \
  --vpc-id vpc-PROD

aws ec2 authorize-security-group-ingress \
  --group-id sg-WEB \
  --protocol tcp --port 443 \
  --source-group sg-ALB

aws ec2 create-security-group \
  --group-name app-tier-sg \
  --description "App tier - only from web tier"

aws ec2 authorize-security-group-ingress \
  --group-id sg-APP \
  --protocol tcp --port 8080 \
  --source-group sg-WEB

# Kubernetes NetworkPolicy for pod-level segmentation
cat << 'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-allow-web-only
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: api-server
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web-frontend
      ports:
        - protocol: TCP
          port: 8080
EOF
```

### Paso 5: Habilitar Verificación Continua y Registro

Implementa verificación continua de la confianza en lugar de una autenticación única.

```bash
# Configure CloudWatch to monitor access decisions
aws logs create-log-group --log-group-name /verified-access/access-logs

# Enable Verified Access logging
aws ec2 modify-verified-access-instance-logging-configuration \
  --verified-access-instance-id vai-INSTANCE_ID \
  --access-logs '{
    "CloudWatchLogs": {
      "Enabled": true,
      "LogGroup": "/verified-access/access-logs"
    }
  }'

# Query access logs for denied requests
aws logs start-query \
  --log-group-name /verified-access/access-logs \
  --start-time $(date -d "24 hours ago" +%s) \
  --end-time $(date +%s) \
  --query-string '
    fields @timestamp, identity.user, http_request.url, decision
    | filter decision = "deny"
    | sort @timestamp desc
    | limit 50
  '
```

## Conceptos clave

| Término | Definición |
|------|------------|
| Zero Trust | Modelo de seguridad que exige verificación estricta de identidad para cada persona y dispositivo que accede a recursos, sin importar la ubicación de red |
| ZTNA | Zero Trust Network Access, tecnología que implementa principios zero trust ofreciendo acceso basado en identidad y contexto a las aplicaciones |
| Proxy Consciente de Identidad | Servicio proxy que verifica la identidad del usuario y el contexto del dispositivo antes de permitir acceso a aplicaciones backend, reemplazando el acceso VPN |
| Microsegmentación | Técnica de seguridad de red que crea zonas granulares alrededor de cargas de trabajo o aplicaciones individuales para limitar el movimiento lateral |
| BeyondCorp | Implementación de arquitectura zero trust de Google que traslada los controles de acceso desde el perímetro de red hacia usuarios y dispositivos individuales |
| Verificación Continua | Evaluación permanente de identidad del usuario, salud del dispositivo y contexto de acceso durante toda la sesión, no solo al iniciar sesión |

## Herramientas y Sistemas

- **GCP Identity-Aware Proxy**: Implementación BeyondCorp de Google que ofrece acceso consciente del contexto a aplicaciones web y VMs
- **AWS Verified Access**: Servicio de AWS para acceso zero trust a aplicaciones basado en verificación de identidad y postura del dispositivo
- **Azure Conditional Access**: Motor de políticas de Microsoft para aplicar controles basados en usuario, dispositivo, ubicación y riesgo
- **Cloudflare Access**: Solución ZTNA entregada en la nube que ofrece acceso consciente de la identidad a aplicaciones internas
- **Zscaler ZPA**: Plataforma ZTNA empresarial que reemplaza la VPN con acceso a nivel de aplicación basado en identidad y contexto

## Escenarios comunes

### Escenario: Reemplazo de VPN Corporativa con Acceso Zero Trust para Aplicaciones en la Nube

**Contexto**: Una organización con 2,000 empleados accede a más de 30 aplicaciones internas en la nube mediante un concentrador VPN tradicional. Problemas de rendimiento y seguridad motivan la adopción de ZTNA.

**Enfoque**:
1. Inventaría todas las aplicaciones accedidas actualmente mediante VPN y clasifícalas por sensibilidad
2. Despliega GCP IAP o AWS Verified Access para aplicaciones internas basadas en web
3. Configura políticas de acceso condicional que exijan MFA y dispositivo conforme para todas las aplicaciones
4. Implementa microsegmentación mediante grupos de seguridad para limitar el movimiento lateral entre capas
5. Configura verificación continua con reautenticación cada 4 horas para aplicaciones sensibles
6. Migra a los usuarios por fases, comenzando por aplicaciones de bajo riesgo y monitoreando los registros de acceso
7. Desmantela la VPN una vez que todas las aplicaciones sean accesibles mediante ZTNA con registro completo

**Errores comunes**: No todas las aplicaciones admiten integración con proxy consciente de la identidad. Las aplicaciones heredadas de cliente grueso pueden requerir soluciones ZTNA basadas en agente en lugar de proxy. La evaluación de postura del dispositivo exige desplegar gestión de endpoints en todos los equipos corporativos. Documenta procedimientos de emergencia (break-glass) en caso de indisponibilidad del proveedor de identidad.

## Formato de salida

```
Zero Trust Network Access Implementation Report
==================================================
Organization: Acme Corp
Implementation Date: 2026-02-23
Applications Migrated: 24 / 30

ZTNA ARCHITECTURE:
  Identity Provider: Microsoft Entra ID
  Access Proxy: AWS Verified Access + GCP IAP
  Device Management: Microsoft Intune
  MFA: FIDO2 + Authenticator App

ACCESS POLICY COVERAGE:
  Applications requiring MFA:          30 / 30 (100%)
  Applications requiring compliant device: 24 / 30 (80%)
  Applications with continuous verification: 18 / 30 (60%)
  Applications with location restrictions:  12 / 30 (40%)

SECURITY IMPROVEMENTS:
  VPN-related incidents (before):      12/month
  ZTNA-related incidents (after):       2/month
  Mean time to detect unauthorized access: 4 min (was 2 hours)
  Lateral movement paths eliminated:   85%

MIGRATION STATUS:
  Phase 1 (low-risk apps):     12/12 complete
  Phase 2 (medium-risk apps):  12/12 complete
  Phase 3 (high-risk apps):     0/6  in progress
  VPN decommission:            Scheduled after Phase 3
```
