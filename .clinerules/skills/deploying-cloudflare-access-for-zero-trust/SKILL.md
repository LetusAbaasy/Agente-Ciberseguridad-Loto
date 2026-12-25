---
name: deploying-cloudflare-access-for-zero-trust
description: Implementa Cloudflare Access con Cloudflare Tunnel para acceso de confianza cero a aplicaciones autoalojadas, configurando políticas basadas en identidad, comprobaciones de postura del dispositivo y registro de clientes WARP como reemplazo de VPN. Úsalo cuando se reemplace la VPN con Cloudflare One, se expongan aplicaciones internas sin puertos entrantes abiertos o se asegure el acceso de contratistas/terceros a aplicaciones específicas.
domain: cybersecurity
subdomain: zero-trust-architecture
tags:
- cloudflare
- cloudflare-access
- zero-trust
- cloudflare-tunnel
- warp
- ztna
- cloudflare-one
atlas_techniques:
- AML.T0051
- AML.T0054
- AML.T0056
nist_ai_rmf:
- MEASURE-2.7
- MEASURE-2.5
- GOVERN-6.1
- MAP-5.1
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1133
- T1078
- T1190
- T1021
---

# Implementación de Cloudflare Access para Confianza Cero

## Cuándo Usar

- Cuando se reemplace la infraestructura VPN con acceso a aplicaciones basado en identidad usando Cloudflare One
- Cuando se expongan aplicaciones internas autoalojadas mediante Cloudflare Tunnel sin abrir puertos entrantes
- Cuando se implemente ZTNA para un personal distribuido accediendo a aplicaciones web, servicios SSH y RDP
- Cuando se necesite una solución de confianza cero económica con capacidades integradas de DLP, CASB y SWG
- Cuando se requiera asegurar el acceso de contratistas y terceros a aplicaciones específicas sin acceso completo a la red

**No usar** para aplicaciones que requieran conexiones UDP persistentes no soportadas por Cloudflare Tunnel, para entornos que requieran acceso air-gapped o completamente en premisas, o cuando las regulaciones prohíban enrutar el tráfico a través de infraestructura cloud de terceros.

## Requisitos Previos

- Cuenta de Cloudflare con suscripción Zero Trust (gratuita para hasta 50 usuarios, planes pagados para equipos más grandes)
- Nombre de dominio gestionado por DNS de Cloudflare (o capacidad para añadir registros CNAME)
- Servidor Linux, Windows o macOS para ejecutar el demonio `cloudflared` del túnel
- Proveedor de identidad: Okta, Microsoft Entra ID, Google Workspace, GitHub u otro proveedor SAML/OIDC
- Cliente WARP de Cloudflare para inscripción de dispositivos (opcional pero recomendado)

## Flujo de Trabajo

### Paso 1: Crear un Túnel de Cloudflare hacia Aplicaciones Internas

Instala `cloudflared` y crea un túnel persistente para exponer servicios internos.

```bash
# Install cloudflared on Ubuntu/Debian
curl -L https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb \
  -o cloudflared.deb
sudo dpkg -i cloudflared.deb

# Authenticate cloudflared with your Cloudflare account
cloudflared tunnel login

# Create a named tunnel
cloudflared tunnel create internal-apps
# Output: Created tunnel internal-apps with id xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx

# Configure tunnel routes to internal applications
cat > ~/.cloudflared/config.yml << 'EOF'
tunnel: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
credentials-file: /home/admin/.cloudflared/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx.json

ingress:
  - hostname: wiki.company.com
    service: http://localhost:8080
  - hostname: git.company.com
    service: http://10.1.1.50:3000
  - hostname: grafana.company.com
    service: http://10.1.1.60:3000
  - hostname: ssh.company.com
    service: ssh://localhost:22
  - hostname: rdp.company.com
    service: rdp://10.1.1.100:3389
  # Catch-all rule (required)
  - service: http_status:404
EOF

# Route DNS to the tunnel
cloudflared tunnel route dns internal-apps wiki.company.com
cloudflared tunnel route dns internal-apps git.company.com
cloudflared tunnel route dns internal-apps grafana.company.com

# Run tunnel as a systemd service
sudo cloudflared service install
sudo systemctl enable cloudflared
sudo systemctl start cloudflared

# Verify tunnel status
cloudflared tunnel info internal-apps
```

### Paso 2: Configurar Integración con Proveedor de Identidad

Configura autenticación con el proveedor de identidad de tu organización.

```bash
# Using Cloudflare API to configure Okta as IdP
curl -X PUT "https://api.cloudflare.com/client/v4/accounts/{account_id}/access/identity_providers" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "Corporate Okta",
    "type": "okta",
    "config": {
      "client_id": "OKTA_CLIENT_ID",
      "client_secret": "OKTA_CLIENT_SECRET",
      "okta_account": "company.okta.com",
      "api_token": "OKTA_API_TOKEN",
      "claims": ["email", "groups", "name"],
      "email_claim_name": "email"
    }
  }'

# Configure Microsoft Entra ID as additional IdP
curl -X POST "https://api.cloudflare.com/client/v4/accounts/{account_id}/access/identity_providers" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "Microsoft Entra ID",
    "type": "azureAD",
    "config": {
      "client_id": "AZURE_APP_CLIENT_ID",
      "client_secret": "AZURE_APP_CLIENT_SECRET",
      "directory_id": "AZURE_TENANT_ID",
      "support_groups": true,
      "claims": ["email", "groups", "name"]
    }
  }'
```

### Paso 3: Crear Aplicaciones y Políticas de Acceso

Define aplicaciones Access con políticas basadas en identidad para cada servicio interno.

```bash
# Create Access application for internal wiki
curl -X POST "https://api.cloudflare.com/client/v4/accounts/{account_id}/access/apps" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "Internal Wiki",
    "domain": "wiki.company.com",
    "type": "self_hosted",
    "session_duration": "8h",
    "auto_redirect_to_identity": true,
    "http_only_cookie_attribute": true,
    "same_site_cookie_attribute": "lax",
    "logo_url": "https://company.com/wiki-logo.png",
    "allowed_idps": ["OKTA_IDP_ID", "AZURE_IDP_ID"]
  }'

# Create Allow policy for the wiki application
curl -X POST "https://api.cloudflare.com/client/v4/accounts/{account_id}/access/apps/{app_id}/policies" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "Allow Engineering Team",
    "decision": "allow",
    "precedence": 1,
    "include": [
      {"group": {"id": "ENGINEERING_GROUP_ID"}},
      {"okta": {"name": "Engineering", "identity_provider_id": "OKTA_IDP_ID"}}
    ],
    "require": [
      {"device_posture": {"integration_uid": "CROWDSTRIKE_INTEGRATION_ID"}}
    ]
  }'

# Create Access application for SSH access
curl -X POST "https://api.cloudflare.com/client/v4/accounts/{account_id}/access/apps" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "SSH Access",
    "domain": "ssh.company.com",
    "type": "ssh",
    "session_duration": "4h",
    "auto_redirect_to_identity": true
  }'
```

### Paso 4: Implementar Cliente WARP para Inscripción de Dispositivos

Inscribe dispositivos corporativos usando el cliente WARP de Cloudflare para acceso a red privada y comprobación de postura del dispositivo.

```bash
# Create device enrollment rule
curl -X POST "https://api.cloudflare.com/client/v4/accounts/{account_id}/devices/policy" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "Corporate Device Enrollment",
    "match": "identity.email matches \".*@company\\.com$\"",
    "precedence": 100,
    "enabled": true,
    "gateway_unique_id": "GATEWAY_ID",
    "support_url": "https://helpdesk.company.com/warp-help"
  }'

# Install WARP on macOS via MDM (Jamf/Intune)
# Download: https://developers.cloudflare.com/cloudflare-one/connections/connect-devices/warp/download-warp/
# Deploy with MDM configuration profile:
cat > warp_mdm_config.plist << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>organization</key>
    <string>company</string>
    <key>auto_connect</key>
    <integer>1</integer>
    <key>switch_locked</key>
    <true/>
    <key>onboarding</key>
    <false/>
</dict>
</plist>
EOF

# Install Cloudflare root certificate for TLS inspection
# Download from: https://developers.cloudflare.com/cloudflare-one/connections/connect-devices/warp/user-side-certificates/
sudo cp cloudflare-root-ca.pem /usr/local/share/ca-certificates/cloudflare-root-ca.crt
sudo update-ca-certificates

# Configure split tunnel to route private network through WARP
curl -X PUT "https://api.cloudflare.com/client/v4/accounts/{account_id}/devices/policy/{policy_id}/fallback_domains" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '[
    {"suffix": "internal.corp", "description": "Internal corporate domain"},
    {"suffix": "10.0.0.0/8", "description": "Private network range"}
  ]'
```

### Paso 5: Configurar Comprobaciones de Postura del Dispositivo

Integra señales de seguridad del endpoint en las políticas de Access.

```bash
# Add CrowdStrike device posture integration
curl -X POST "https://api.cloudflare.com/client/v4/accounts/{account_id}/devices/posture/integration" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "CrowdStrike Falcon",
    "type": "crowdstrike_s2s",
    "config": {
      "api_url": "https://api.crowdstrike.com",
      "client_id": "CS_API_CLIENT_ID",
      "client_secret": "CS_API_CLIENT_SECRET",
      "customer_id": "CS_CUSTOMER_ID"
    },
    "interval": "10m"
  }'

# Create device posture rule for disk encryption
curl -X POST "https://api.cloudflare.com/client/v4/accounts/{account_id}/devices/posture" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "Disk Encryption Required",
    "type": "disk_encryption",
    "match": [{"platform": "windows"}, {"platform": "mac"}],
    "input": {"requireAll": true}
  }'

# Create device posture rule for OS version
curl -X POST "https://api.cloudflare.com/client/v4/accounts/{account_id}/devices/posture" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "Minimum OS Version",
    "type": "os_version",
    "match": [{"platform": "windows"}],
    "input": {"version": "10.0.19045", "operator": ">="}
  }'
```

### Paso 6: Configurar Registro y Análisis

Configura registro para decisiones de acceso y monitoreo de salud del túnel.

```bash
# Enable Logpush for Access audit logs to S3
curl -X POST "https://api.cloudflare.com/client/v4/accounts/{account_id}/logpush/jobs" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "access-audit-logs",
    "output_options": {
      "field_names": ["RayID","Action","Allowed","AppDomain","AppUUID","Connection","Country","CreatedAt","Email","IPAddress","PurposeJustificationPrompt","PurposeJustificationResponse","TemporaryAccessDuration","UserUID"],
      "timestamp_format": "rfc3339"
    },
    "destination_conf": "s3://security-logs-bucket/cloudflare-access/?region=us-east-1&access-key-id=AKID&secret-access-key=SECRET",
    "dataset": "access_requests",
    "enabled": true
  }'

# Query access logs via GraphQL Analytics API
curl -X POST "https://api.cloudflare.com/client/v4/graphql" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{
    "query": "{ viewer { accounts(filter: {accountTag: \"ACCOUNT_ID\"}) { accessLoginRequestsAdaptiveGroups(filter: {datetime_gt: \"2026-02-22T00:00:00Z\"}, limit: 100, orderBy: [count_DESC]) { dimensions { action appName userEmail country } count } } } }"
  }'
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Cloudflare Tunnel | Conexión encriptada solo saliente desde tu infraestructura a la red de Cloudflare, expone servicios internos sin abrir puertos de firewall entrantes |
| Cloudflare Access | Proxy basado en identidad que evalúa cada solicitud contra políticas de acceso antes de conceder acceso a aplicaciones protegidas |
| WARP Client | Agente de extremo de Cloudflare que enruta el tráfico del dispositivo a través de su red para la aplicación de políticas y acceso a red privada |
| Aplicación Access | Objeto de configuración que define un recurso protegido (autoalojado, SaaS o infraestructura) con políticas asociadas de acceso |
| Postura del Dispositivo | Señales de salud del endpoint (versión OS, cifrado disco, estado EDR) evaluadas como condiciones en las políticas de Access |
| Cloudflare One | Plataforma unificada SASE que combina ZTNA (Access), SWG (Gateway), CASB, DLP y RBI |

## Herramientas y Sistemas

- **Cloudflare Access**: Proxy basado en identidad que proporciona autorización por solicitud
- **Cloudflare Tunnel (cloudflared)**: Demonio que crea túneles encriptados desde redes internas a la edge de Cloudflare
- **WARP Client**: Agente multiplataforma para inscripción de dispositivos, filtrado DNS y ruteo de red privada
- **Cloudflare Gateway**: Gateway Web Seguro que proporciona filtrado DNS/HTTP y inspección DLP
- **Cloudflare Logpush**: Streaming en tiempo real de logs a destinos externos SIEM y almacenamiento
- **Access for Infrastructure**: Acceso SSH y RDP con certificados de corta duración y grabación de sesiones

## Escenarios Comunes

### Escenario: Startup con 200 Empleados Implementando Confianza Cero desde Cero

**Contexto**: Una startup SaaS con 200 empleados y sin VPN existente quiere proporcionar acceso seguro a herramientas internas (Grafana, APIs internas, entornos de pruebas) que corren en AWS. El presupuesto es limitado y el equipo no tiene personal dedicado de seguridad.

**Enfoque**:
1. Comienza con la versión gratuita de Cloudflare Zero Trust (hasta 50 usuarios) para prueba de concepto
2. Implementa un `cloudflared` túnel en una instancia EC2 dentro del VPC de producción
3. Exponer Grafana, wiki interno y entornos de pruebas a través del túnel con ruteo DNS
4. Configura Google Workspace como IdP para autenticación SSO
5. Crea políticas Access que requieran dominio @company.com para todas las aplicaciones
6. Agrega comprobaciones de postura del dispositivo para cifrado disco y versión OS
7. Actualiza al plan pagado y despliega cliente WARP en todos los portátiles de empleados mediante MDM
8. Habilita filtrado DNS y inspección HTTP con Gateway para protección contra malware
9. Configura Logpush para enviar logs de acceso a Datadog para monitoreo

**Pitfalls**: El certificado raíz de Cloudflare debe instalarse en todos los dispositivos para que la inspección TLS funcione; algunas aplicaciones pueden romperse con interceptación TLS. La recuperación del túnel requiere ejecutar múltiples instancias `cloudflared` o usar la característica de réplicas de Cloudflare. Las políticas Access siempre deben incluir una regla por defecto de denegar. Las aplicaciones WebSocket pueden requerir configuración específica del túnel.

## Formato de Salida

```
Cloudflare Zero Trust Deployment Report
==================================================
Organization: StartupCorp
Team Name: startupcorp
Deployment Date: 2026-02-23

TUNNEL INFRASTRUCTURE:
  Active Tunnels: 2 (primary + failover)
  Tunnel Status: Healthy
  Connected Edge: Washington DC, Ashburn
  Ingress Routes: 8

ACCESS APPLICATIONS:
  Self-Hosted Apps: 6
  SaaS Apps: 3
  SSH/Infrastructure: 2
  Total Policies: 15

DEVICE ENROLLMENT:
  Enrolled Devices: 187 / 200
  WARP Connected: 182 / 187 (97.3%)
  Posture Compliant: 175 / 187 (93.6%)

ACCESS METRICS (last 30 days):
  Total Requests: 89,432
  Allowed: 88,756 (99.2%)
  Blocked: 676 (0.8%)
  Unique Users: 195
  Countries: 12
  Avg Session Duration: 6.2 hours
```