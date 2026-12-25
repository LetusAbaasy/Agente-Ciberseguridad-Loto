---
name: escaneo-autenticado-con-openvas
description: Configure y ejecute escaneos autenticados (con credenciales) de vulnerabilidades utilizando OpenVAS/Greenbone Vulnerability Management (GVM) con credenciales SSH, SMB o ESXi para detectar vulnerabilidades locales, parches faltantes y configuraciones erróneas en hosts objetivo. Úsese cuando un escaneo a nivel de host necesite iniciar sesión en los sistemas para una inspección profunda, ya que los escaneos autenticados suelen revelar entre 10 y 50 veces más hallazgos que los no autenticados.
domain: cybersecurity
subdomain: vulnerability-management
tags:
- openvas
- gvm
- escaneo-autenticado
- escaneo-de-vulnerabilidades
- greenbone
- seguridad-de-red
- escaneo-con-credenciales
nist_csf:
- ID.RA-01
- ID.RA-02
- ID.IM-02
- ID.RA-06
mitre_attack:
- T1190
- T1203
- T1068
- T1003
- T1110
---

# Escaneo autenticado con OpenVAS

## Descripción general

OpenVAS (Open Vulnerability Assessment Scanner) es el componente escáner del framework Greenbone Vulnerability Management (GVM). Los escaneos autenticados utilizan credenciales válidas (SSH para Linux, SMB para Windows, ESXi para VMware) para iniciar sesión en los sistemas objetivo, permitiendo detectar vulnerabilidades locales, parches faltantes y configuraciones erróneas que los escaneos no autenticados no pueden identificar. Por lo general, los escaneos autenticados encuentran entre 10 y 50 veces más vulnerabilidades que los escaneos sin credenciales.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren escaneo autenticado con OpenVAS.
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados.
- Al ejecutar pruebas de seguridad programadas o actividades de auditoría.
- Al validar controles de seguridad mediante pruebas prácticas.

## Requisitos previos

- GVM 22.x o superior instalado (`gvmd`, `openvas-scanner`, `gsad`, `ospd-openvas`).
- Base de datos PostgreSQL configurada para `gvmd`.
- Redis configurado para `openvas-scanner`.
- Feed de NVT sincronizado (`greenbone-nvt-sync` o `greenbone-feed-sync`).
- Credenciales SSH para objetivos Linux o credenciales SMB para objetivos Windows.
- Acceso de red a los hosts objetivo en los puertos de escaneo.

## Instalación

### Instalar GVM en Kali Linux / Debian
```bash
# Install GVM package
sudo apt update && sudo apt install -y gvm

# Run initial setup (creates admin account, syncs feeds)
sudo gvm-setup

# Check installation status
sudo gvm-check-setup

# Start all GVM services
sudo gvm-start

# Access Greenbone Security Assistant at https://127.0.0.1:9392
```

### Instalar mediante Docker (recomendado para producción)
```bash
# Pull Greenbone Community Edition containers
docker pull greenbone/gvm:stable

# Run with docker-compose
curl -fsSL https://greenbone.github.io/docs/latest/_static/docker-compose-22.4.yml \
  -o docker-compose.yml

# Start the stack
docker compose -f docker-compose.yml -p greenbone-community-edition up -d

# Wait for feed sync (initial sync takes 15-30 minutes)
docker compose -f docker-compose.yml -p greenbone-community-edition \
  logs -f gvmd 2>&1 | grep -i "feed"
```

## Configuración de credenciales

### Credenciales SSH para objetivos Linux
```bash
# Using gvm-cli to create SSH credential with key-based auth
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<create_credential>
    <name>Linux SSH Key</name>
    <type>usk</type>
    <login>scan_user</login>
    <key>
      <private><![CDATA['"$(cat /home/scan_user/.ssh/id_rsa)"']]></private>
      <phrase>key_passphrase</phrase>
    </key>
  </create_credential>'

# SSH credential with password authentication
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<create_credential>
    <name>Linux SSH Password</name>
    <type>up</type>
    <login>scan_user</login>
    <password>scan_password_here</password>
  </create_credential>'
```

### Credenciales SMB para objetivos Windows
```bash
# Create SMB credential for Windows authenticated scanning
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<create_credential>
    <name>Windows SMB Cred</name>
    <type>up</type>
    <login>DOMAIN\scan_account</login>
    <password>smb_password_here</password>
  </create_credential>'
```

### Credenciales ESXi
```bash
# Create ESXi credential for VMware host scanning
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<create_credential>
    <name>ESXi Root</name>
    <type>up</type>
    <login>root</login>
    <password>esxi_password_here</password>
  </create_credential>'
```

## Creación de objetivos de escaneo

```bash
# Create target with SSH credential (Linux hosts)
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<create_target>
    <name>Linux Production Servers</name>
    <hosts>192.168.1.10,192.168.1.11,192.168.1.12</hosts>
    <port_list id="33d0cd82-57c6-11e1-8ed1-406186ea4fc5"/>
    <ssh_credential id="CREDENTIAL_UUID_HERE">
      <port>22</port>
    </ssh_credential>
    <alive_test>ICMP, TCP-ACK Service and ARP Ping</alive_test>
  </create_target>'

# Create target with SMB credential (Windows hosts)
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<create_target>
    <name>Windows Domain Controllers</name>
    <hosts>192.168.1.20,192.168.1.21</hosts>
    <port_list id="33d0cd82-57c6-11e1-8ed1-406186ea4fc5"/>
    <smb_credential id="SMB_CREDENTIAL_UUID_HERE"/>
    <alive_test>ICMP, TCP-ACK Service and ARP Ping</alive_test>
  </create_target>'
```

## Configuración de escaneo

### Configuraciones de escaneo integradas
| Nombre de configuración | OID | Caso de uso |
|-------------------------|-----|-------------|
| Full and fast | `daba56c8-73ec-11df-a475-002264764cea` | Escaneo estándar de producción. |
| Full and deep | `708f25c4-7489-11df-8094-002264764cea` | Escaneo exhaustivo; puede ser disruptivo. |
| System Discovery | `8715c877-47a0-438d-98a3-27c7a6ab2196` | Enumeración de hosts y servicios. |

### Crear configuración de escaneo personalizada para escaneo autenticado
```bash
# Clone "Full and fast" config and customize
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<create_config>
    <copy>daba56c8-73ec-11df-a475-002264764cea</copy>
    <name>Authenticated Full Scan</name>
  </create_config>'
```

## Ejecución del escaneo

### Crear e iniciar la tarea de escaneo
```bash
# Create scan task
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<create_task>
    <name>Weekly Authenticated Scan - Linux Prod</name>
    <config id="CONFIG_UUID"/>
    <target id="TARGET_UUID"/>
    <scanner id="08b69003-5fc2-4037-a479-93b440211c73"/>
  </create_task>'

# Start the scan task
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<start_task task_id="TASK_UUID"/>'

# Check scan progress
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<get_tasks task_id="TASK_UUID"/>'
```

### Programar escaneos recurrentes
```bash
# Create weekly schedule (every Sunday at 2:00 AM UTC)
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<create_schedule>
    <name>Weekly Sunday 2AM</name>
    <icalendar>
BEGIN:VCALENDAR
BEGIN:VEVENT
DTSTART:20240101T020000Z
RRULE:FREQ=WEEKLY;BYDAY=SU
DURATION:PT12H
END:VEVENT
END:VCALENDAR
    </icalendar>
    <timezone>UTC</timezone>
  </create_schedule>'
```

## Exportación de resultados

```bash
# Export scan report as XML
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<get_reports report_id="REPORT_UUID" format_id="a994b278-1f62-11e1-96ac-406186ea4fc5"/>'

# Export as CSV
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<get_reports report_id="REPORT_UUID" format_id="c1645568-627a-11e3-a660-406186ea4fc5"/>'

# Use python-gvm for programmatic access
python3 -c "
from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp
from gvm.transforms import EtreeCheckCommandTransform

connection = UnixSocketConnection(path='/run/gvmd/gvmd.sock')
transform = EtreeCheckCommandTransform()
with Gmp(connection=connection, transform=transform) as gmp:
    gmp.authenticate('admin', 'password')
    reports = gmp.get_reports()
    print(f'Total reports: {len(reports)}')
"
```

## Validación del éxito de la autenticación

```bash
# Check if credentials were accepted during scan
# In the scan report, look for NVT "Authentication tests" results:
# - OID 1.3.6.1.4.1.25623.1.0.103591 (SSH authentication successful)
# - OID 1.3.6.1.4.1.25623.1.0.90023 (SMB authentication successful)

# Verify via gvm-cli
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --gmp-username admin --gmp-password <password> --xml \
  '<get_results filter="name=SSH rows=10 sort-reverse=severity"/>'
```

## Referencias

- [Sitio oficial de OpenVAS](https://www.openvas.org/)
- [Documentación de Greenbone Community Edition](https://greenbone.github.io/docs/latest/)
- [Repositorio GVM en GitHub](https://github.com/greenbone/openvas-scanner)
- [Librería python-gvm](https://github.com/greenbone/python-gvm)
- [Despliegue de GVM con Docker](https://greenbone.github.io/docs/latest/22.4/container/)
