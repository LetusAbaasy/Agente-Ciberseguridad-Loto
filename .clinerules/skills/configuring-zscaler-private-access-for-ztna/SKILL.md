---
name: configurando-zscaler-private-access-para-ztna
description: 'Configura Zscaler Private Access (ZPA) para reemplazar VPN tradicional con acceso de red cero confianza, desplegando App Connectors, definiendo segmentos de aplicaciones, configurando políticas de acceso basadas en identidad y postura del dispositivo, e integrándose con IdPs. Úsalo cuando se reemplace concentradores VPN con ZTNA o se proporcione acceso seguro a aplicaciones internas a usuarios remotos sin conectividad de nivel de red.

  '
domain: cybersecurity
subdomain: zero-trust-architecture
tags:
- zscaler
- zpa
- ztna
- zero-trust
- app-connector
- access-policy
- sase
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1133
- T1078
- T1021
- T1219
- T1190
---

# Configuración de Zscaler Private Access para ZTNA

## Cuándo Usar

- Cuando se reemplace concentradores VPN tradicionales con acceso cero confianza a nivel de aplicación
- Cuando se proporcione acceso seguro a aplicaciones internas a usuarios remotos sin conectividad de nivel de red
- Cuando se implemente acceso con privilegio mínimo donde los usuarios solo vean aplicaciones autorizadas
- Cuando sea necesario hacer invisibles las aplicaciones internas para usuarios no autorizados e internet
- Cuando se integre ZTNA con arquitectura SASE existente usando Zscaler Internet Access (ZIA)

**No usar** para aplicaciones que requieran acceso UDP bruto (ZPA apoya principalmente TCP), para proporcionar acceso de nivel de red completo equivalente a VPN sitio-a-sitio (usa en su lugar AppProtection o branch connector de ZPA) o cuando la organización requiera control de acceso exclusivamente en entornos on-premises sin dependencia en la nube.

## Requisitos previos

- Suscripción a Zscaler Private Access (edición Business o Transformation)
- Identidad proveedor configurado: Okta, Microsoft Entra ID, Ping Identity, o IdP SAML 2.0
- Requerimientos de VM App Connector: máquina virtual Linux (CentOS 7/8, RHEL 7/8, Ubuntu 18.04+, Amazon Linux 2) con mínimo 2 vCPU y 4GB RAM
- Conectividad saliente desde el App Connector hacia la nube ZPA en puerto 443 (no se requieren puertos entrantes)
- Resolución DNS desde el App Connector a los FQDNs de aplicaciones internas
- Zscaler Client Connector desplegado en puntos finales de usuarios

## Flujo de trabajo

### Paso 1: Despliegue de App Connectors en la red de aplicaciones

Los App Connectors establecen túneles salientes únicamente hacia la nube ZPA, proporcionando acceso a aplicaciones internas.

```bash
# Download and install App Connector on Linux VM
# Obtain provisioning key from ZPA Admin Portal > Administration > App Connectors

# For RHEL/CentOS
sudo yum install -y https://yum.private.zscaler.com/yum/el7/zpa-connector-latest.rpm

# For Ubuntu/Debian
curl -sS https://dist.private.zscaler.com/apt/pubkey.gpg | sudo apt-key add -
echo "deb https://dist.private.zscaler.com/apt stable main" | sudo tee /etc/apt/sources.list.d/zpa.list
sudo apt update && sudo apt install -y zpa-connector

# Configure the connector with provisioning key
sudo /opt/zscaler/bin/zpa-connector configure \
  --provision-key "PROVISIONING_KEY_FROM_PORTAL"

# Start the connector service
sudo systemctl enable zpa-connector
sudo systemctl start zpa-connector

# Verify connector status
sudo systemctl status zpa-connector
sudo /opt/zscaler/bin/zpa-connector status

# Deploy second connector for HA (minimum 2 per site)
# Repeat on second VM with same App Connector Group provisioning key
```

### Paso 2: Definir grupos de servidores y segmentos de aplicaciones

Asocia las aplicaciones internas a grupos de servidores y crea segmentos de aplicaciones.

```text
ZPA Admin Portal Configuration:

1. Server Groups:
   Navigate to: Administration > App Connectors > Server Groups
   - Name: "DC-East-Servers"
   - App Connector Group: "DC-East-Connectors"
   - Servers:
     - hr-portal.internal.corp (10.1.1.50, TCP 443)
     - finance-app.internal.corp (10.1.1.51, TCP 443)
     - git.internal.corp (10.1.2.10, TCP 22, 443)

2. Application Segments:
   Navigate to: Resources > Application Segments > Add Application Segment
   - Name: "HR Applications"
   - Domain/URL: hr-portal.internal.corp
   - TCP Ports: 443
   - Server Group: DC-East-Servers
   - Health Reporting: Continuous
   - Bypass Type: Never (force all traffic through ZPA)

   - Name: "Engineering Tools"
   - Domain/URL: git.internal.corp, ci.internal.corp, wiki.internal.corp
   - TCP Ports: 22, 80, 443
   - Server Group: DC-East-Servers
   - Segment Group: "Engineering Segment Group"
```

### Paso 3: Configurar políticas de acceso

Define quién puede acceder a qué segmentos de aplicaciones basado en identidad y postura del dispositivo.

```text
ZPA Admin Portal > Policies > Access Policy:

Rule 1: HR Team Access
  - Name: "HR Portal Access"
  - Action: ALLOW
  - Criteria:
    - User Groups: "HR-Department" (from IdP)
    - Application Segment: "HR Applications"
    - Device Posture Profile: "Corporate Managed Device"
    - Client Type: Zscaler Client Connector
  - Conditions:
    - SAML Attribute: department = "Human Resources"
    - Device Trust Level: "HIGH" (CrowdStrike ZTA score > 70)

Rule 2: Engineering Access
  - Name: "Engineering Tools Access"
  - Action: ALLOW
  - Criteria:
    - User Groups: "Engineering-Team", "DevOps-Team"
    - Application Segment: "Engineering Tools"
    - Device Posture Profile: "Developer Workstation"
  - Conditions:
    - Machine Group: "Engineering Laptops"

Rule 3: Contractor Limited Access
  - Name: "Contractor Wiki Access"
  - Action: ALLOW
  - Criteria:
    - User Groups: "External-Contractors"
    - Application Segment: "Wiki Only"
    - Client Type: Zscaler Client Connector OR Browser Access
  - Conditions:
    - Time Window: Mon-Fri 08:00-18:00 EST

Rule 4: Default Deny
  - Name: "Block All Other Access"
  - Action: DENY
  - Criteria: All Users, All Applications
  - Log: Enabled
```

### Paso 4: Configurar perfiles de postura de dispositivos

Integra señales de postura de dispositivo desde herramientas de seguridad en puntos finales.

```text
ZPA Admin Portal > Administration > Device Posture:

Profile 1: Corporate Managed Device
  - CrowdStrike Falcon: Running, ZTA Score >= 60
  - OS: Windows 10 21H2+, macOS 13+, Ubuntu 22.04+
  - Disk Encryption: Enabled (BitLocker/FileVault)
  - Firewall: Enabled
  - Screen Lock: Enabled

Profile 2: Developer Workstation
  - Inherits: Corporate Managed Device
  - CrowdStrike Falcon: ZTA Score >= 70
  - Patch Level: Within 30 days of latest
  - Certificate: Valid corporate certificate present

Profile 3: BYOD Device
  - OS: Latest minus 1 version
  - Browser: Chrome 120+ or Edge 120+
  - Antivirus: Any recognized AV running
```

### Paso 5: Habilitar acceso por navegador para ZTNA sin cliente

Configura el acceso por navegador para usuarios que no tengan instalado el Zscaler Client Connector.

```text
ZPA Admin Portal > Resources > Application Segments:

For "HR Applications" segment:
  - Enable Browser Access: Yes
  - Browser Access Type: HTTPS
  - Custom Domain: hr.access.company.com
  - Certificate: Upload TLS certificate for custom domain
  - Authentication: SAML via corporate IdP
  - Session Timeout: 4 hours
  - Clipboard Control: Disabled for sensitive apps
  - File Upload/Download: Restricted

For Browser Access Portal:
  - Portal URL: access.company.com
  - IdP: Microsoft Entra ID (SAML 2.0)
  - MFA: Required
  - Applications shown: Only authorized per user group
```

### Paso 6: Configurar registro y monitoreo

Establece la transmisión de logs para integración con SIEM y monitoreo continuo.

```text
ZPA Admin Portal > Administration > Log Streaming Service:

Log Receiver Configuration:
  - Name: "Splunk-SIEM"
  - Type: Splunk (HEC)
  - Destination: https://splunk-hec.company.com:8088
  - HEC Token: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
  - Log Types:
    - User Activity: Enabled
    - App Connector Status: Enabled
    - Audit Logs: Enabled
    - Browser Access: Enabled

# Splunk search for ZPA access anomalies
index=zscaler_zpa sourcetype=zpa:useractivity
| where action="denied"
| stats count by user, application, policy_name
| where count > 10
| sort -count
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| App Connector | Servicio ligero en Linux que crea túneles cifrados salientes únicamente desde redes internas hacia la nube ZPA, proporcionando acceso a aplicaciones sin requerir puertos entrantes |
| Segmento de Aplicación | Agrupamiento lógico de aplicaciones internas definido por FQDN/IP y puertos, mapeado a grupos de servidores para enfoque de políticas de acceso |
| Grupo de Servidores | Colección de servidores de aplicación asociados con grupos de App Connector que pueden atender solicitudes para segmentos de aplicación |
| Política de Acceso | Reglas que definen qué usuarios/grupos pueden acceder a qué segmentos de aplicaciones bajo qué condiciones (postura del dispositivo, hora, ubicación) |
| Zscaler Client Connector | Agente en punto final instalado en dispositivos de usuario que enruta el tráfico hacia la nube ZPA para enfoque de políticas y acceso a aplicaciones |
| Acceso por Navegador | Opción de ZTNA sin cliente permitiendo acceso a aplicaciones mediante navegador web sin requerir instalación del Zscaler Client Connector |

## Herramientas y Sistemas

- **Zscaler Private Access (ZPA)**: Plataforma nativa en la nube de ZTNA que reemplaza VPN con acceso basado en identidad a aplicaciones
- **Zscaler Client Connector**: Agente multiplataforma en punto final que enruta tráfico a través de ZPA para enfoque de políticas
- **App Connector de ZPA**: Punto final de túnel saliente solo desplegado en redes de aplicación
- **Portal Administrativo de ZPA**: Consola web de gestión para configuración de políticas, segmentos y conectores
- **Servicio de Transmisión de Logs de ZPA (LSS)**: Exportación en tiempo real de logs a plataformas SIEM (Splunk, Sentinel, QRadar)
- **Integración con CrowdStrike ZTA**: Puntuación de postura del dispositivo para enfoque condicional de políticas de acceso

## Escenarios Comunes

### Escenario: Migración de organización de 500 usuarios desde Cisco AnyConnect VPN a ZPA

**Contexto**: Una empresa de servicios financieros con 500 empleados utiliza Cisco AnyConnect para acceso remoto. La configuración split-tunnel del VPN crea brechas de seguridad, y el modo full-tunnel causa problemas de rendimiento. La empresa necesita control de acceso a nivel de aplicación para cumplir con SOX.

**Enfoque**:
1. Desplegar 4 App Connectors (2 por centro de datos) con configuración HA
2. Definir segmentos de aplicaciones para 20 aplicaciones internas agrupadas por función empresarial
3. Configurar políticas de acceso que mapeen grupos AD a segmentos de aplicación con requisitos de postura del dispositivo
4. Integrar puntuaciones ZTA de CrowdStrike como entrada de postura del dispositivo (mínimo 60 para estándar, 80 para aplicaciones financieras)
5. Habilitar acceso por navegador para contratistas que acceden al portal de proveedores
6. Configurar LSS para transmitir logs de acceso a Splunk para rastro auditivo SOX
7. Operación paralela durante 3 semanas: VPN y ZPA lado a lado
8. Desactivar conexiones VPN tras validar todo el acceso a aplicaciones mediante ZPA

**Pitfalls**: El DNS del App Connector debe resolver todos los FQDN internos utilizados en segmentos de aplicación. Los segmentos de dominio comodín pueden causar problemas de rendimiento si son demasiado amplios. El acceso por navegador no soporta todos los marcos web (aplicaciones con WebSocket intensivo pueden requerir Client Connector). La integración CrowdStrike ZTA requiere despliegue del sensor Falcon en todos los puntos finales antes de aplicar políticas de postura.