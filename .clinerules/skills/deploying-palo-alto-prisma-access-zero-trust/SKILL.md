---
name: despliegue-de-palo-alto-prisma-access-zero-trust
description: Despliega Palo Alto Networks Prisma Access para acceso a la red de confianza cero basado en SASE, configurando agentes GlobalProtect, conectores ZTNA, aplicación de políticas de seguridad e integración con Strata Cloud Manager para administración unificada. Úsala al implementar SASE de nivel empresarial con ZTNA/SWG/CASB/FWaaS integrados, reemplazar VPN y firewalls de sucursal con seguridad entregada en la nube o integrar ZTNA con infraestructura Palo Alto NGFW existente.
domain: ciberseguridad
subdomain: arquitectura-zero-trust
tags:
- prisma-access
- palo-alto
- ztna
- sase
- globalprotect
- strata-cloud-manager
- zero-trust
nist_ai_rmf:
- GOVERN-1.1
- MEASURE-2.7
- MANAGE-3.1
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1133
- T1078
- T1071.001
- T1572
---

# Despliegue de Palo Alto Prisma Access Zero Trust

## Cuándo Usar

- Al implementar SASE de nivel empresarial con ZTNA, SWG, CASB y FWaaS integrados
- Al reemplazar tanto VPN como firewalls de sucursal por seguridad entregada en la nube
- Al necesitar prevención avanzada de amenazas (WildFire, DNS Security) para tráfico de acceso remoto
- Al desplegar confianza cero tanto para usuarios móviles como para conexiones de redes remotas (sucursales)
- Al integrar ZTNA con infraestructura existente de Palo Alto NGFW mediante Strata Cloud Manager

**No usar** para organizaciones pequeñas (< 200 usuarios) donde soluciones ZTNA más simples son suficientes, para entornos que solo requieren acceso a aplicaciones web sin seguridad de red completa ni cuando las restricciones presupuestarias impiden el licenciamiento SASE empresarial.

## Prerrequisitos

- Licencia de Prisma Access (Business Premium o equivalente)
- Tenant de Strata Cloud Manager (SCM) configurado
- Agente GlobalProtect para despliegue en endpoints
- VM de Conector ZTNA: 4 vCPU, 8GB RAM, 128GB disco (VMware, AWS, Azure o GCP)
- Proveedor de identidad: Okta, Entra ID, Ping Identity (SAML 2.0)
- Palo Alto Cortex Data Lake para almacenamiento de registros

## Flujo de Trabajo

### Paso 1: Configurar Infraestructura de Prisma Access en Strata Cloud Manager

Configura la infraestructura en la nube para conexiones de usuarios móviles y redes remotas.

```text
Strata Cloud Manager > Prisma Access > Infrastructure Settings:

Mobile Users Configuration:
  - Service Connection: Auto-selected based on user location
  - DNS Servers: 10.1.1.10, 10.1.1.11 (corporate DNS)
  - IP Pool for Mobile Users: 10.100.0.0/16
  - Authentication: SAML with Okta (Primary), Entra ID (Secondary)
  - GlobalProtect Portal: portal.company.com
  - GlobalProtect Gateway: Auto (nearest Prisma Access location)

Infrastructure Subnet:
  - Range: 172.16.0.0/16
  - Allocation: /24 per Prisma Access location
```

### Paso 2: Desplegar Conectores ZTNA para Acceso a Aplicaciones Privadas

Instala Conectores ZTNA para proporcionar acceso seguro a aplicaciones internas.

```bash
# Deploy ZTNA Connector on VMware (OVA)
# Download OVA from Strata Cloud Manager > Prisma Access > ZTNA Connectors

# AWS deployment via CloudFormation
aws cloudformation create-stack \
  --stack-name prisma-ztna-connector \
  --template-url https://prisma-access-connector-templates.s3.amazonaws.com/ztna-connector-aws.yaml \
  --parameters \
    ParameterKey=VpcId,ParameterValue=vpc-PROD \
    ParameterKey=SubnetId,ParameterValue=subnet-PRIVATE \
    ParameterKey=InstanceType,ParameterValue=m5.xlarge \
    ParameterKey=TenantServiceGroup,ParameterValue=TSG_ID \
    ParameterKey=ConnectorName,ParameterValue=dc-east-connector-01

# Verify connector registration
# Strata Cloud Manager > Prisma Access > ZTNA Connectors
# Status should show "Connected" with nearest Prisma Access location

# Deploy second connector for HA
# ZTNA Connector auto-discovers nearest Prisma Access location
# IPSec tunnel uses: ecp384/aes256/sha512 for IKE and ESP
# Bandwidth: up to 2 Gbps per connector
```

### Paso 3: Definir Aplicaciones y Políticas de Acceso

Crea definiciones de aplicaciones que apunten a aplicaciones internas a través de Conectores ZTNA.

```text
Strata Cloud Manager > Prisma Access > Applications:

Application 1: Internal Wiki
  - FQDN: wiki.internal.corp
  - Port: TCP 443
  - ZTNA Connector: dc-east-connector-01
  - Protocol: HTTPS
  - Health Check: Enabled (HTTP GET /health)

Application 2: Source Code Repository
  - FQDN: git.internal.corp
  - Ports: TCP 22, 443
  - ZTNA Connector: dc-east-connector-01, dc-east-connector-02
  - Protocol: HTTPS, SSH

Application 3: Finance ERP
  - FQDN: erp.internal.corp
  - Port: TCP 443
  - ZTNA Connector: dc-east-connector-01
  - Protocol: HTTPS
  - User Authentication: Required (re-auth every 2h)

Strata Cloud Manager > Policies > Security Policy:

Rule 1: Engineering Access to Dev Tools
  Source: User Group "Engineering" (from Okta SAML)
  Destination: Application "Source Code Repository", "Internal Wiki"
  HIP Profile: "Managed Device with CrowdStrike"
  Action: Allow
  Logging: Enabled
  Threat Prevention: Best Practice profile

Rule 2: Finance Access to ERP
  Source: User Group "Finance"
  Destination: Application "Finance ERP"
  HIP Profile: "Compliant Device - High Security"
  Action: Allow
  SSL Decryption: Forward Proxy
  DLP Profile: "Financial Data Protection"

Rule 3: Default Deny Private Apps
  Source: Any
  Destination: Any Private App
  Action: Deny
  Logging: Enabled
```

### Paso 4: Configurar Host Information Profile (HIP) para Postura de Dispositivo

Define los requisitos de postura de dispositivo mediante comprobaciones HIP.

```text
Strata Cloud Manager > Objects > GlobalProtect > HIP Objects:

HIP Object: "CrowdStrike Running"
  - Vendor: CrowdStrike
  - Product: Falcon Sensor
  - Is Running: Yes
  - Minimum Version: 7.10

HIP Object: "Disk Encryption Enabled"
  - Windows: BitLocker = Encrypted
  - macOS: FileVault = Encrypted

HIP Object: "OS Patch Level"
  - Windows: >= 10.0.22631
  - macOS: >= 14.0

HIP Profile: "Managed Device with CrowdStrike"
  - Match: "CrowdStrike Running" AND "Disk Encryption Enabled"

HIP Profile: "Compliant Device - High Security"
  - Match: "CrowdStrike Running" AND "Disk Encryption Enabled" AND "OS Patch Level"
```

### Paso 5: Desplegar Agente GlobalProtect en Endpoints

Despliega el agente GlobalProtect para conectividad segura.

```bash
# Deploy GlobalProtect via Intune (Windows)
# MSI download from Strata Cloud Manager > GlobalProtect > Agent Downloads

# GlobalProtect pre-deployment configuration
# pre-deploy.xml for automated portal connection:
cat > pre-deploy.xml << 'EOF'
<GlobalProtect>
  <Settings>
    <portal>portal.company.com</portal>
    <connect-method>pre-logon</connect-method>
    <authentication-override>
      <generate-cookie>yes</generate-cookie>
      <cookie-lifetime>24</cookie-lifetime>
    </authentication-override>
  </Settings>
</GlobalProtect>
EOF

# Verify GlobalProtect connection status
# GlobalProtect system tray > Settings > Connection Details
# Should show: Connected to nearest Prisma Access gateway
# IPSec tunnel established with full threat prevention
```

### Paso 6: Configurar Registro y Monitoreo

Configura la integración con Cortex Data Lake y los paneles de monitoreo.

```text
Strata Cloud Manager > Prisma Access > Monitoring:

Log Forwarding:
  - Cortex Data Lake: Enabled (all log types)
  - SIEM Forwarding: Splunk HEC (https://splunk-hec.company.com:8088)
  - Log Types: Traffic, Threat, URL, WildFire, GlobalProtect, HIP Match

Dashboard Monitoring:
  - Mobile Users: Active connections, locations, bandwidth
  - ZTNA Connectors: Health, latency, tunnel status
  - Security Events: Threats blocked, DLP violations, HIP failures
  - Application Usage: Top apps, top users, denied access attempts

Alerting:
  - ZTNA Connector down: Email + PagerDuty
  - HIP failure rate > 10%: Email to IT
  - Threat detected on mobile user: SOC alert
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Prisma Access | Plataforma SASE entregada en la nube de Palo Alto que proporciona FWaaS, SWG, CASB, DLP y ZTNA desde una única arquitectura |
| Conector ZTNA | Conector basado en VM que establece túneles IPSec desde redes internas hacia Prisma Access para acceso a aplicaciones privadas |
| GlobalProtect | Agente endpoint que proporciona conectividad segura a Prisma Access con verificaciones HIP y VPN siempre activa |
| Host Information Profile (HIP) | Comprobaciones de postura del dispositivo que evalúan el estado de seguridad del endpoint (EDR, cifrado, parches) antes de conceder acceso |
| Strata Cloud Manager | Consola de administración unificada para políticas de seguridad de Prisma Access, NGFW y Prisma Cloud |
| Cortex Data Lake | Plataforma de almacenamiento y analítica de registros basada en la nube para telemetría de seguridad de Palo Alto |

## Herramientas y Sistemas

- **Prisma Access**: SASE entregado en la nube con ZTNA, SWG, CASB, DLP y FWaaS integrados
- **Strata Cloud Manager (SCM)**: Gestión unificada de políticas en los productos de seguridad de Palo Alto
- **Agente GlobalProtect**: Agente de conectividad de endpoints con recopilación de datos HIP
- **Conector ZTNA**: Conector de túnel solo saliente para acceso a aplicaciones internas
- **Cortex Data Lake**: Almacenamiento centralizado de registros con analítica y detección de amenazas
- **WildFire**: Análisis y prevención de malware en la nube integrado con Prisma Access

## Escenarios Comunes

### Escenario: Migración SASE Empresarial para Organización de 5,000 Usuarios

**Contexto**: Una empresa manufacturera con 5,000 usuarios en 15 oficinas está consolidando VPN, SWG y firewalls de sucursal en Prisma Access SASE. Los usuarios acceden a más de 50 aplicaciones internas y necesitan seguridad consistente sin importar la ubicación.

**Enfoque**:
1. Despliega Conectores ZTNA en 3 centros de datos (2 por centro para alta disponibilidad) para acceso a aplicaciones internas
2. Configura GlobalProtect con conexión pre-logon para seguridad siempre activa
3. Define más de 50 definiciones de aplicaciones en SCM con mapeos de FQDN y puertos
4. Crea perfiles HIP: Estándar (cifrado + AV), Mejorado (+ CrowdStrike + parches)
5. Construye políticas de seguridad que mapeen grupos de usuarios a aplicaciones con requisitos HIP
6. Habilita perfiles de prevención de amenazas (Anti-Spyware, Anti-Virus, WildFire, URL Filtering)
7. Despliega el agente GlobalProtect vía SCCM en los 5,000 endpoints por fases
8. Configura el reenvío de Cortex Data Lake a Splunk para monitoreo del SOC
9. Retira los concentradores VPN y los dispositivos firewall de sucursal

**Errores Comunes**: El Conector ZTNA requiere un mínimo de 4 vCPU y 8GB RAM; un aprovisionamiento insuficiente provoca latencia. Pre-logon de GlobalProtect requiere certificados de máquina para autenticarse antes del inicio de sesión del usuario. Los intervalos de verificación HIP deben ser de 60 segundos como mínimo para evitar impacto en el rendimiento. Planifica un piloto de 4 a 6 semanas antes del despliegue completo.

## Formato de Salida

```
Prisma Access ZTNA Deployment Report
==================================================
Organization: ManufactureCorp
Deployment Date: 2026-02-23

INFRASTRUCTURE:
  ZTNA Connectors: 6 (2x DC-East, 2x DC-West, 2x DC-EU)
  Prisma Access Locations: 8 (auto-selected)
  GlobalProtect Portal: portal.manufacturecorp.com

APPLICATION ACCESS:
  Defined Applications: 52
  Active ZTNA Connections: 3,247
  Average Latency: 12ms

ENDPOINT DEPLOYMENT:
  GlobalProtect Deployed: 4,812 / 5,000 (96.2%)
  HIP Compliant: 4,567 / 4,812 (94.9%)
  HIP Failures: 245 (top: missing patches 120, encryption 85)

SECURITY (last 30 days):
  Threats Blocked: 1,234
  DLP Violations: 89
  URL Blocked: 45,678
  WildFire Submissions: 2,345
```
