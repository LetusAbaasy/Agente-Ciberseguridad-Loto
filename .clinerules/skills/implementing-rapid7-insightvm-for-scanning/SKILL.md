---
name: implementando-rapid7-insightvm-para-escaneo
description: Despliega y configura Rapid7 InsightVM Security Console y Scan Engines,
  incluyendo plantillas de escaneo, escaneo autenticado e integración con Insight Agent,
  para escaneo de vulnerabilidades autenticado y no autenticado en entornos empresariales.
  Úsalo al desplegar infraestructura InsightVM, configurar escaneos autenticados de vulnerabilidades
  o integrar evaluación continua de activos mediante Insight Agent.
domain: cybersecurity
subdomain: vulnerability-management
tags:
- rapid7
- insightvm
- vulnerability-scanning
- nexpose
- scan-engine
- asset-discovery
- authenticated-scanning
nist_csf:
- ID.RA-01
- ID.RA-02
- ID.IM-02
- ID.RA-06
mitre_attack:
- T1190
- T1203
- T1068
---

# Implementación de Rapid7 InsightVM para escaneo

## Descripción general
Rapid7 InsightVM (anteriormente Nexpose) es una plataforma empresarial de gestión de vulnerabilidades que combina escaneo local mediante Security Console y Scan Engines con analítica en la nube a través de Insight Platform. InsightVM aprovecha la biblioteca de investigación de vulnerabilidades de Rapid7, conocimiento de exploits de Metasploit, datos globales de comportamiento de atacantes, telemetría de escaneo en todo Internet e informes en tiempo real para ofrecer visibilidad integral de vulnerabilidades. Esta habilidad cubre el despliegue de Security Console, la configuración de Scan Engines, plantillas de escaneo, escaneo autenticado e integración con Insight Agent para evaluación continua.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de escaneo con Rapid7 InsightVM en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos
- Servidor con requisitos mínimos: 16 GB RAM, 4 núcleos de CPU, 500 GB de disco (Security Console)
- Scan Engine: 8 GB RAM, 4 núcleos de CPU, 100 GB de disco
- Acceso de red a las subredes objetivo (los puertos varían según el tipo de escaneo)
- Credenciales administrativas para escaneo autenticado (SSH, WMI, SNMP)
- Licencia de Rapid7 InsightVM y cuenta en Insight Platform
- Base de datos PostgreSQL (incluida con Security Console)

## Conceptos clave

### Componentes de la arquitectura InsightVM

#### Security Console
Servidor de gestión central que:
- Aloja la interfaz web de administración (puerto predeterminado 3780)
- Almacena los resultados del escaneo en una base de datos PostgreSQL integrada
- Gestiona el despliegue de Scan Engines y la programación de escaneos
- Genera informes y tableros
- Se conecta a Rapid7 Insight Platform para analítica en la nube

Nota: Security Console NO es compatible con entornos en contenedores.

#### Scan Engines
Componentes de escaneo distribuidos que:
- Realizan escaneo activo de red sobre los activos objetivo
- Pueden desplegarse en distintos segmentos de red para entornos segmentados
- Están disponibles como imágenes de contenedor en Docker Hub para un despliegue flexible
- Envían resultados de vuelta a Security Console

#### Insight Agent
Agente ligero de endpoint que ofrece:
- Evaluación continua de vulnerabilidades sin escaneos de red
- Evaluación de endpoints remotos o itinerantes
- Complemento al escaneo basado en motores para cobertura integral
- Actualizaciones de inventario de activos en tiempo real

### Tipos de plantillas de escaneo

| Plantilla | Caso de uso | Profundidad |
|----------|----------|-------|
| Discovery Scan | Inventario de activos, enumeración de hosts | Baja |
| Full Audit without Web Spider | Evaluación estándar de vulnerabilidades | Media |
| Full Audit Enhanced Logging | Evaluación profunda con registro detallado | Alta |
| HIPAA Compliance | Cumplimiento normativo sanitario | Alta |
| PCI ASV Audit | Requisito de escaneo externo PCI DSS | Alta |
| CIS Policy Compliance | Comparativa de configuración (benchmarking) | Media |
| Web Spider | Descubrimiento y evaluación de aplicaciones web | Media |

## Flujo de trabajo

### Paso 1: Instalar Security Console

```bash
# Download InsightVM installer (Linux)
chmod +x Rapid7Setup-Linux64.bin
./Rapid7Setup-Linux64.bin -c

# Verify service is running
systemctl status nexposeconsole.service

# Access web interface
# https://<console-ip>:3780
```

Configuración inicial:
1. Navega a `https://localhost:3780`
2. Completa el asistente de configuración con la clave de licencia
3. Configura los ajustes de base de datos (se recomienda PostgreSQL integrado)
4. Establece credenciales de administrador
5. Activa la conexión con Insight Platform para analítica en la nube

### Paso 2: Desplegar Scan Engines distribuidos

```bash
# Install Scan Engine on remote server
./Rapid7Setup-Linux64.bin -c

# During installation, select "Scan Engine only"
# Pair with Security Console using shared secret

# Docker-based Scan Engine deployment
docker pull rapid7/insightvm-scan-engine
docker run -d \
  --name scan-engine \
  -p 40814:40814 \
  -e CONSOLE_HOST=<console-ip> \
  -e CONSOLE_PORT=3780 \
  -e ENGINE_NAME=DMZ-Scanner \
  -e SHARED_SECRET=<pairing-secret> \
  rapid7/insightvm-scan-engine
```

Empareja motores en Security Console:
1. Administration > Scan Engines > New Scan Engine
2. Ingresa el nombre de host/IP del motor y puerto (predeterminado 40814)
3. Utiliza el secreto compartido para la autenticación
4. Verifica que el estado de conectividad muestre "Active"

### Paso 3: Configurar sitios de descubrimiento de activos

```
Site Configuration:
  Name:           Production-Network
  Scan Engine:    Primary-Engine-01
  Scan Template:  Full Audit without Web Spider

  Included Assets:
    - 10.0.0.0/8     (Internal network)
    - 172.16.0.0/12   (DMZ network)

  Excluded Assets:
    - 10.0.0.1        (Core router - fragile)
    - 10.0.100.0/24   (ICS/SCADA segment)

  Schedule:
    Frequency:    Weekly
    Day:          Sunday
    Time:         02:00 AM
    Max Duration: 8 hours
```

### Paso 4: Configurar escaneo autenticado

#### Credenciales de Windows (WMI)
```
Credential Type:    Microsoft Windows/Samba (SMB/CIFS)
Domain:             CORP.EXAMPLE.COM
Username:           svc_insightvm_scan
Password:           <service-account-password>
Authentication:     NTLM

Privilege Elevation:
  Type:   None (use domain admin or local admin)
```

#### Credenciales de Linux/Unix (SSH)
```
Credential Type:    Secure Shell (SSH)
Username:           insightvm_scan
Authentication:     SSH Key (preferred) or Password
SSH Private Key:    /opt/rapid7/.ssh/scan_key
Port:               22

Privilege Elevation:
  Type:             sudo
  sudo User:        root
  sudo Password:    <sudo-password>
```

#### Credenciales de bases de datos
```
Credential Type:    Microsoft SQL Server
Instance:           MSSQLSERVER
Domain:             CORP
Username:           insightvm_db_scan
Authentication:     Windows Authentication

Credential Type:    Oracle
Port:               1521
SID:                ORCL
Username:           insightvm_scan
```

### Paso 5: Configurar plantillas de escaneo

Plantilla personalizada para escaneo equilibrado:
```
Template Name:      Enterprise-Standard-Scan

Service Discovery:
  TCP Ports:        Well-known (1-1024) + common services
  UDP Ports:        DNS(53), SNMP(161), NTP(123), TFTP(69)
  Method:           SYN scan (stealth)

Vulnerability Checks:
  Safe checks only: Enabled
  Skip potential:   Disabled
  Web spidering:    Disabled (separate template)
  Policy checks:    Enabled (CIS benchmarks)

Performance:
  Max parallel assets:     10
  Max requests per second: 100
  Timeout per asset:       30 minutes
  Retries:                 2
```

### Paso 6: Configurar despliegue de Insight Agent

```powershell
# Windows Agent Installation (via GPO or SCCM)
msiexec /i agentInstaller-x86_64.msi /quiet /norestart `
  CUSTOMTOKEN=<platform-token> `
  CUSTOMCONFIG=<agent-config>

# Linux Agent Installation
chmod +x agent_installer.sh
./agent_installer.sh install_start \
  --token <platform-token>

# Verify agent connectivity
# Check InsightVM console: Assets > Agent Management
```

### Paso 7: Configurar flujos de remediación

```
Remediation Project:
  Name:             Q1-2025-Critical-Remediation

  Scope:
    Severity:       Critical + High
    CVSS Score:     >= 7.0
    Assets:         Production-Network site

  Assignment:
    Team:           Infrastructure-Ops
    Due Date:       2025-03-31

  Tracking:
    Auto-verify:    Enabled (re-scan on next scheduled scan)
    Notification:   Email on overdue items
    Escalation:     Manager notification at 75% SLA
```

### Paso 8: Integración por API para automatización

```python
import requests
import json

class InsightVMClient:
    """Rapid7 InsightVM API v3 client for automation."""

    def __init__(self, console_url, api_key):
        self.base_url = f"{console_url}/api/3"
        self.session = requests.Session()
        self.session.headers.update({
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}"
        })
        self.session.verify = not os.environ.get("SKIP_TLS_VERIFY", "").lower() == "true"  # Set SKIP_TLS_VERIFY=true for self-signed certs in lab environments

    def get_sites(self):
        """List all configured scan sites."""
        response = self.session.get(f"{self.base_url}/sites")
        response.raise_for_status()
        return response.json().get("resources", [])

    def start_scan(self, site_id, engine_id=None, template_id=None):
        """Trigger an ad-hoc scan for a site."""
        payload = {}
        if engine_id:
            payload["engineId"] = engine_id
        if template_id:
            payload["templateId"] = template_id

        response = self.session.post(
            f"{self.base_url}/sites/{site_id}/scans",
            json=payload
        )
        response.raise_for_status()
        return response.json()

    def get_asset_vulnerabilities(self, asset_id):
        """Retrieve vulnerabilities for a specific asset."""
        response = self.session.get(
            f"{self.base_url}/assets/{asset_id}/vulnerabilities"
        )
        response.raise_for_status()
        return response.json().get("resources", [])

    def get_scan_status(self, scan_id):
        """Check the status of a running scan."""
        response = self.session.get(f"{self.base_url}/scans/{scan_id}")
        response.raise_for_status()
        return response.json()

    def create_remediation_project(self, name, description, assets, vulns):
        """Create a remediation tracking project."""
        payload = {
            "name": name,
            "description": description,
            "assets": {"includedTargets": {"addresses": assets}},
            "vulnerabilities": {"includedVulnerabilities": vulns}
        }
        response = self.session.post(
            f"{self.base_url}/remediations",
            json=payload
        )
        response.raise_for_status()
        return response.json()


# Usage
client = InsightVMClient("https://insightvm-console:3780", "api-key-here")
sites = client.get_sites()
for site in sites:
    print(f"Site: {site['name']} - Assets: {site.get('assets', 0)}")
```

## Buenas prácticas
1. Despliega Scan Engines cerca de las redes objetivo para minimizar el tráfico de escaneo que atraviesa firewalls
2. Utiliza Insight Agents para portátiles itinerantes y trabajadores remotos que no siempre son alcanzables mediante escaneo de red
3. Combina escaneo basado en agentes y en motores para obtener la vista más precisa de vulnerabilidades
4. Configura ventanas de exclusión durante horas críticas de negocio para evitar impacto operativo
5. Prueba las credenciales antes de ejecutar escaneos completos para validar la autenticación
6. Habilita comprobaciones seguras para evitar denegaciones de servicio accidentales en sistemas de producción
7. Separa los sitios de escaneo por segmento de red, unidad de negocio o alcance de cumplimiento
8. Aprovecha los grupos de activos basados en etiquetas para informes dinámicos y seguimiento de remediación

## Errores comunes
- Ejecutar escaneos completos en horario laboral causando congestión de red o degradación del servicio
- Utilizar únicamente escaneos no autenticados, omitiendo entre el 60 y el 80 % de las vulnerabilidades locales
- No excluir dispositivos frágiles (impresoras, ICS/SCADA, dispositivos médicos) de plantillas agresivas
- No distribuir Scan Engines entre segmentos de red, generando cuellos de botella en firewalls
- Ignorar el consumo de recursos del motor de escaneo, provocando escaneos incompletos
- No configurar límites de duración de escaneo, permitiendo que escaneos prolongados consuman recursos indefinidamente

## Habilidades relacionadas
- `performing-agentless-vulnerability-scanning`
- `building-vulnerability-data-pipeline-with-api`
- `implementing-wazuh-for-vulnerability-detection`
- `performing-remediation-validation-scanning`