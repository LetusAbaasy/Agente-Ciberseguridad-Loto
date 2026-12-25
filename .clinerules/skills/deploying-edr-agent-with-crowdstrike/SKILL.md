---
name: despliegue-de-agente-edr-con-crowdstrike
description: 'Despliega y configura agentes EDR CrowdStrike Falcon en endpoints empresariales para habilitar detección de amenazas en tiempo real, análisis de comportamiento y respuesta automatizada. Úsala al incorporar endpoints a la cobertura EDR, configurar políticas de detección o integrar la telemetría de Falcon con plataformas SIEM. Se activa para solicitudes que involucren despliegue de CrowdStrike, instalación del sensor Falcon, configuración de políticas EDR o detección y respuesta en endpoints.

  '
domain: ciberseguridad
subdomain: seguridad-de-endpoints
tags:
- endpoint
- edr
- CrowdStrike
- Falcon
- deteccion-de-amenazas
- despliegue-de-sensores
nist_ai_rmf:
- GOVERN-1.1
- MEASURE-2.7
- MANAGE-3.1
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1003.001
- T1055
- T1059.001
- T1486
- T1071.001
---
# Despliegue de Agente EDR con CrowdStrike

## Cuándo Usar

Usa esta habilidad cuando:
- Despliegues sensores CrowdStrike Falcon en endpoints Windows, macOS o Linux
- Configures políticas de prevención y detección de Falcon para distintos grupos de endpoints
- Integres telemetría de CrowdStrike con SIEM (Splunk, Elastic, Sentinel) para detección correlacionada
- Soluciones problemas de conectividad, rendimiento o detección del sensor

**No usar** esta habilidad para desplegar otras soluciones EDR (Carbon Black, SentinelOne) ni para protección de cargas de trabajo en la nube de Falcon (usa guías de despliegue específicas para la nube).

## Prerrequisitos

- Acceso a la consola CrowdStrike Falcon con el rol Falcon Administrator
- Customer ID (CID) y paquete instalador del sensor Falcon
- Acceso administrativo/root en los endpoints objetivo
- Acceso de red: los endpoints deben alcanzar la nube de CrowdStrike (ts01-b.cloudsink.net en el puerto 443)
- Herramienta de despliegue: SCCM, Intune, GPO, Ansible o instalación manual

## Flujo de Trabajo

### Paso 1: Obtener el Instalador del Sensor Falcon y el CID

```
1. Log into Falcon Console: https://falcon.crowdstrike.com
2. Navigate: Host setup and management → Sensor downloads
3. Download the appropriate installer:
   - Windows: WindowsSensor_<version>.exe
   - macOS: FalconSensorMacOS_<version>.pkg
   - Linux: falcon-sensor_<version>_amd64.deb / .rpm
4. Copy the Customer ID (CID) from the Sensor downloads page
   - CID format: <32-char-hex>-<2-char-checksum>
```

### Paso 2: Desplegar el Sensor Falcon - Windows

**Instalación silenciosa por línea de comandos**:
```cmd
WindowsSensor_7.18.17106.exe /install /quiet /norestart CID=<YOUR_CID>
```

**Despliegue con SCCM**:
```
1. Create an Application in SCCM
2. Deployment type: Script Installer
3. Install command: WindowsSensor_7.18.17106.exe /install /quiet /norestart CID=<CID>
4. Detection method: Registry key exists
   - HKLM\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default
5. Deploy to target collection
6. Deployment purpose: Required (for mandatory installation)
```

**Despliegue con Microsoft Intune**:
```
1. Navigate: Devices → Windows → Configuration profiles
2. Create Win32 app deployment
3. Upload .intunewin package (wrapped sensor installer)
4. Install command: WindowsSensor_7.18.17106.exe /install /quiet /norestart CID=<CID>
5. Detection rule: File exists C:\Windows\System32\drivers\CrowdStrike\csagent.sys
6. Assign to device group
```

**Despliegue con GPO**:
```powershell
# Create startup script that checks for existing installation
$sensorPath = "C:\Windows\System32\drivers\CrowdStrike\csagent.sys"
if (-not (Test-Path $sensorPath)) {
    Start-Process -FilePath "\\fileserver\CrowdStrike\WindowsSensor.exe" `
      -ArgumentList "/install /quiet /norestart CID=<CID>" -Wait
}
```

### Paso 3: Desplegar el Sensor Falcon - Linux

```bash
# Debian/Ubuntu
sudo dpkg -i falcon-sensor_7.18.0-17106_amd64.deb
sudo /opt/CrowdStrike/falconctl -s -f --cid=<YOUR_CID>
sudo systemctl start falcon-sensor
sudo systemctl enable falcon-sensor

# RHEL/CentOS
sudo yum install falcon-sensor-7.18.0-17106.el8.x86_64.rpm
sudo /opt/CrowdStrike/falconctl -s -f --cid=<YOUR_CID>
sudo systemctl start falcon-sensor
sudo systemctl enable falcon-sensor

# Verify sensor is running and connected
sudo /opt/CrowdStrike/falconctl -g --rfm-state
# Expected output: rfm-state=false (sensor is communicating with cloud)
```

### Paso 4: Desplegar el Sensor Falcon - macOS

```bash
# Install sensor package
sudo installer -pkg FalconSensorMacOS_7.18.pkg -target /

# Set CID
sudo /Applications/Falcon.app/Contents/Resources/falconctl license <YOUR_CID>

# Grant Full Disk Access and System Extension via MDM profile
# Required for macOS Ventura+ (manual approval or MDM PPPC profile)
# MDM payload: com.crowdstrike.falcon.Agent → SystemExtension + Full Disk Access

# Verify sensor status
sudo /Applications/Falcon.app/Contents/Resources/falconctl stats
```

### Paso 5: Configurar Políticas de Prevención

En la Consola Falcon, ve a Configuration → Prevention Policies:

**Configuraciones recomendadas de política de prevención**:
```
Machine Learning:
  - Cloud ML: Aggressive (extra protection, may increase false positives)
  - Sensor ML: Moderate
  - Adware & PUP: Moderate

Behavioral Protection:
  - On Write: Enabled (detect malware on file creation)
  - On Sensor ML: Enabled
  - Interpreter-Only: Enabled (detect script-based attacks)

Exploit Mitigation:
  - Exploit behavior protection: Enabled
  - Memory scanning: Enabled (detects in-memory attacks)
  - Code injection: Enabled

Ransomware:
  - Ransomware protection: Enabled
  - Shadow copy protection: Enabled
  - MBR protection: Enabled
```

**Crea políticas separadas para**:
- Estaciones de trabajo (configuraciones agresivas)
- Servidores (configuraciones moderadas para evitar falsos positivos en cargas de trabajo de servidor)
- Infraestructura crítica (máxima protección con listas de excepciones)

### Paso 6: Configurar Políticas de Respuesta

```
Real-Time Response:
  - Enable RTR for all sensor groups
  - Configure RTR admin vs. RTR responder roles
  - Enable script execution (for IR teams)
  - Enable file extraction (for forensics)

Network Containment:
  - Pre-authorize containment for specific host groups
  - Configure containment exclusions (allow management traffic)

Automated Response:
  - Enable automated remediation for high-confidence detections
  - Configure kill process action for ransomware detections
  - Enable quarantine for malware file detections
```

### Paso 7: Validar el Despliegue

```powershell
# Windows: Check Falcon sensor status
sc query csagent
# Expected: RUNNING

# Check sensor version
reg query "HKLM\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default" /v AgentVersion

# Verify cloud connectivity
# In Falcon Console: Host Management → Hosts → search for hostname
# Status should show "Online" with last seen timestamp < 5 minutes
```

**Probar capacidad de detección**:
```powershell
# CrowdStrike provides test detection samples
# Download CsTestDetect.exe from Falcon Console → Host setup
# Run on endpoint to generate a test detection
.\CsTestDetect.exe
# Verify detection appears in Falcon Console within 60 seconds
```

### Paso 8: Integración con SIEM

```
# Falcon SIEM Connector (Streaming API)
# Configure in Falcon Console: Support → API Clients and Keys

# Create API client with scope: Event Streams → Read
# Use falcon-siem-connector or Falcon Data Replicator (FDR)

# Splunk integration:
# Install CrowdStrike Falcon Event Streams Technical Add-on from Splunkbase
# Configure: Settings → Data inputs → CrowdStrike Falcon Event Streams
# Enter API Client ID and Secret
# Index: crowdstrike_events

# Elastic integration:
# Use Elastic Agent with CrowdStrike module
# Configure: Fleet → Agent policies → Add integration → CrowdStrike
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Sensor Falcon** | Agente ligero en modo kernel (25-30 MB) que recopila telemetría de endpoints y aplica políticas de prevención |
| **CID (Customer ID)** | Identificador único que asocia el sensor con tu tenant de CrowdStrike Falcon |
| **RFM (Reduced Functionality Mode)** | Estado donde el sensor opera con capacidad limitada debido a la pérdida de conectividad con la nube |
| **Sensor Grouping Tags** | Etiquetas aplicadas durante la instalación para asignar automáticamente hosts a grupos y políticas |
| **RTR (Real-Time Response)** | Capacidad de shell remoto para que los equipos de respuesta a incidentes interactúen con endpoints a través de Falcon |
| **IOA (Indicators of Attack)** | Detecciones de comportamiento basadas en técnicas de adversarios en lugar de firmas estáticas |

## Herramientas y Sistemas

- **CrowdStrike Falcon Console**: Plataforma de administración alojada en la nube para todos los módulos de Falcon
- **Falcon SIEM Connector**: Transmite eventos de detección y auditoría a plataformas SIEM
- **Falcon Data Replicator (FDR)**: Transmite telemetría sin procesar de endpoints a S3/almacenamiento en la nube para cacería
- **CrowdStrike Falcon API (OAuth2)**: API RESTful para automatización, integración y flujos de trabajo personalizados
- **PSFalcon**: Módulo de PowerShell para automatización de la API de CrowdStrike Falcon

## Errores Comunes

- **CID faltante durante la instalación**: El sensor se instala pero nunca se conecta a la nube de Falcon. Pasa siempre el CID durante la instalación, no después.
- **Proxy no configurado**: En entornos con proxies web, configura el proxy durante la instalación: `/install /quiet CID=<CID> APP_PROXYNAME=proxy.corp.com APP_PROXYPORT=8080`.
- **Extensión de sistema de macOS bloqueada**: macOS requiere aprobación explícita para extensiones de kernel/sistema. Usa MDM para aprobar previamente las extensiones de CrowdStrike antes del despliegue.
- **Productos de seguridad en conflicto**: Ejecutar múltiples productos EDR/AV provoca problemas de rendimiento y falsos positivos. Coordina exclusiones o elimina el AV heredado antes de desplegar Falcon.
- **Fijación de versión del sensor**: Falcon actualiza automáticamente los sensores de forma predeterminada. Fija las versiones del sensor en la consola para entornos con control de cambios antes de probar nuevas versiones.
