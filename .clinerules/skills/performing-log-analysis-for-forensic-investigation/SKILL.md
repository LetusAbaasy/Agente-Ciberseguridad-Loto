---
name: realizacion-analisis-registros-investigacion-forense
description: Recopila, analiza y correlaciona registros del sistema, aplicaciones y seguridad
  para reconstruir eventos y establecer líneas de tiempo durante investigaciones forenses.
domain: cybersecurity
subdomain: digital-forensics
tags:
- analisis-forense
- analisis-de-registros
- siem
- correlacion-de-eventos
- analisis-de-linea-de-tiempo
- recoleccion-de-evidencia
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1005
- T1074
- T1119
- T1070
- T1685.002
---

# Realización de Análisis de Registros para Investigación Forense

## Cuándo Usar
- Al reconstruir la línea de tiempo de un incidente de seguridad a partir de las fuentes de registros disponibles
- Durante investigaciones posteriores a una brecha para identificar el acceso inicial, el movimiento lateral y la exfiltración
- Al correlacionar eventos a través de múltiples sistemas y fuentes de registros
- Para establecer evidencia de acceso no autorizado o violaciones de políticas
- Al preparar informes forenses que requieren una cronología detallada de eventos

## Requisitos Previos
- Acceso a los archivos de registro recopilados (registros de eventos de Windows, syslog, registros de aplicaciones)
- Herramientas de análisis de registros (LogParser, jq, awk o ELK Stack)
- Comprensión de formatos de registro (EVTX, syslog, JSON, CSV)
- Marcas de tiempo sincronizadas mediante NTP en todas las fuentes de registros para su correlación
- Almacenamiento suficiente para la agregación e indexación de registros
- Herramientas de análisis de línea de tiempo (log2timeline, Plaso)

## Flujo de Trabajo

### Paso 1: Recopilar y Preservar las Fuentes de Registros

```bash
# Create case log directory structure
mkdir -p /cases/case-2024-001/logs/{windows,linux,network,application,web}

# Extract Windows Event Logs from forensic image
cp /mnt/evidence/Windows/System32/winevt/Logs/*.evtx /cases/case-2024-001/logs/windows/

# Key Windows Event Logs to collect
# Security.evtx - Authentication, access control, policy changes
# System.evtx - Service starts/stops, driver loads, system errors
# Application.evtx - Application errors and events
# Microsoft-Windows-PowerShell%4Operational.evtx - PowerShell execution
# Microsoft-Windows-Sysmon%4Operational.evtx - Sysmon detailed events
# Microsoft-Windows-TaskScheduler%4Operational.evtx - Scheduled tasks
# Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx - RDP

# Collect Linux logs
cp /mnt/evidence/var/log/auth.log* /cases/case-2024-001/logs/linux/
cp /mnt/evidence/var/log/syslog* /cases/case-2024-001/logs/linux/
cp /mnt/evidence/var/log/kern.log* /cases/case-2024-001/logs/linux/
cp /mnt/evidence/var/log/secure* /cases/case-2024-001/logs/linux/
cp /mnt/evidence/var/log/audit/audit.log* /cases/case-2024-001/logs/linux/

# Collect web server logs
cp /mnt/evidence/var/log/apache2/access.log* /cases/case-2024-001/logs/web/
cp /mnt/evidence/var/log/nginx/access.log* /cases/case-2024-001/logs/web/

# Hash all collected logs for integrity
find /cases/case-2024-001/logs/ -type f -exec sha256sum {} \; > /cases/case-2024-001/logs/log_hashes.txt
```

### Paso 2: Analizar Registros de Eventos de Windows

```bash
# Install python-evtx for EVTX parsing
pip install python-evtx

# Convert EVTX to XML/JSON for analysis
python3 -c "
import Evtx.Evtx as evtx
import json, xml.etree.ElementTree as ET

with evtx.Evtx('/cases/case-2024-001/logs/windows/Security.evtx') as log:
    for record in log.records():
        print(record.xml())
" > /cases/case-2024-001/logs/windows/Security_parsed.xml

# Using evtxexport (libevtx-utils)
sudo apt-get install libevtx-utils
evtxexport /cases/case-2024-001/logs/windows/Security.evtx \
   > /cases/case-2024-001/logs/windows/Security_exported.txt

# Key Security Event IDs to investigate
# 4624 - Successful logon
# 4625 - Failed logon
# 4648 - Logon using explicit credentials (runas, lateral movement)
# 4672 - Special privileges assigned (admin logon)
# 4688 - Process creation (with command line if auditing enabled)
# 4697 - Service installed
# 4698/4702 - Scheduled task created/updated
# 4720 - User account created
# 4732 - Member added to security-enabled local group
# 1102 - Audit log cleared

# Extract specific events with python-evtx
python3 << 'PYEOF'
import Evtx.Evtx as evtx
import xml.etree.ElementTree as ET

target_events = ['4624', '4625', '4648', '4672', '4688', '4697', '1102']

with evtx.Evtx('/cases/case-2024-001/logs/windows/Security.evtx') as log:
    for record in log.records():
        root = ET.fromstring(record.xml())
        ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        event_id = root.find('.//ns:EventID', ns).text
        if event_id in target_events:
            time = root.find('.//ns:TimeCreated', ns).get('SystemTime')
            print(f"[{time}] EventID: {event_id}")
            for data in root.findall('.//ns:Data', ns):
                print(f"  {data.get('Name')}: {data.text}")
            print()
PYEOF
```

### Paso 3: Analizar y Examinar Entradas de Linux/Syslog

```bash
# Parse auth.log for SSH and sudo events
grep -E '(sshd|sudo|su\[|passwd|useradd|usermod)' \
   /cases/case-2024-001/logs/linux/auth.log* | \
   sort > /cases/case-2024-001/analysis/auth_events.txt

# Extract failed SSH login attempts
grep 'Failed password' /cases/case-2024-001/logs/linux/auth.log* | \
   awk '{print $1,$2,$3,$9,$11}' | sort | uniq -c | sort -rn \
   > /cases/case-2024-001/analysis/failed_ssh.txt

# Extract successful SSH logins
grep 'Accepted' /cases/case-2024-001/logs/linux/auth.log* | \
   awk '{print $1,$2,$3,$9,$11}' > /cases/case-2024-001/analysis/successful_ssh.txt

# Parse audit logs for file access and command execution
ausearch -if /cases/case-2024-001/logs/linux/audit.log \
   --start 2024-01-15 --end 2024-01-20 \
   -m EXECVE > /cases/case-2024-001/analysis/audit_commands.txt

ausearch -if /cases/case-2024-001/logs/linux/audit.log \
   -m USER_AUTH,USER_LOGIN,USER_CMD \
   > /cases/case-2024-001/analysis/audit_auth.txt

# Parse web access logs for suspicious requests
cat /cases/case-2024-001/logs/web/access.log* | \
   grep -iE '(union.*select|<script|\.\.\/|cmd\.exe|/etc/passwd)' \
   > /cases/case-2024-001/analysis/web_attacks.txt

# Extract unique IP addresses from web logs
awk '{print $1}' /cases/case-2024-001/logs/web/access.log* | \
   sort | uniq -c | sort -rn > /cases/case-2024-001/analysis/web_ips.txt
```

### Paso 4: Correlacionar Eventos entre Fuentes

```bash
# Normalize timestamps and merge log sources
python3 << 'PYEOF'
import csv
import datetime
from collections import defaultdict

events = []

# Parse Windows Security events (pre-exported to CSV)
with open('/cases/case-2024-001/analysis/windows_events.csv') as f:
    reader = csv.DictReader(f)
    for row in reader:
        events.append({
            'timestamp': row['TimeCreated'],
            'source': 'Windows-Security',
            'event_id': row['EventID'],
            'description': row['Description'],
            'details': row.get('Details', '')
        })

# Parse Linux auth events
with open('/cases/case-2024-001/analysis/auth_events.txt') as f:
    for line in f:
        parts = line.strip().split()
        if len(parts) >= 6:
            events.append({
                'timestamp': ' '.join(parts[:3]),
                'source': 'Linux-Auth',
                'event_id': parts[4].rstrip(':'),
                'description': ' '.join(parts[5:]),
                'details': ''
            })

# Sort by timestamp
events.sort(key=lambda x: x['timestamp'])

# Write correlated timeline
with open('/cases/case-2024-001/analysis/correlated_timeline.csv', 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=['timestamp', 'source', 'event_id', 'description', 'details'])
    writer.writeheader()
    writer.writerows(events)

print(f"Total correlated events: {len(events)}")
PYEOF

# Quick correlation: find events within time windows
# Look for lateral movement patterns
grep "4648\|4624.*Type.*3\|4624.*Type.*10" /cases/case-2024-001/analysis/windows_events.csv | \
   sort > /cases/case-2024-001/analysis/lateral_movement.txt
```

### Paso 5: Generar el Informe de Línea de Tiempo Forense

```bash
# Create structured investigation report
cat << 'REPORT' > /cases/case-2024-001/analysis/log_analysis_report.txt
LOG ANALYSIS FORENSIC REPORT
=============================
Case: 2024-001
Analyst: [Examiner Name]
Date: $(date -u)

LOG SOURCES ANALYZED:
- Windows Security Event Log (Security.evtx) - 245,678 events
- Windows System Event Log (System.evtx) - 45,234 events
- Windows PowerShell Operational - 12,456 events
- Linux auth.log - 34,567 entries
- Apache access.log - 567,890 entries
- Linux audit.log - 89,012 entries

KEY FINDINGS:
1. Initial Access: [timestamp] - Successful RDP login from external IP
2. Privilege Escalation: [timestamp] - New admin account created
3. Lateral Movement: [timestamp] - Pass-the-hash detected across 3 systems
4. Data Exfiltration: [timestamp] - Large data transfer to external IP
5. Log Tampering: [timestamp] - Security event log cleared (Event 1102)

TIMELINE OF EVENTS:
[See correlated_timeline.csv for complete chronology]
REPORT

# Package analysis artifacts
tar -czf /cases/case-2024-001/log_analysis_package.tar.gz \
   /cases/case-2024-001/analysis/
```

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| Correlación de eventos | Vinculación de eventos relacionados entre múltiples fuentes de registros por hora, IP, usuario o sesión |
| Normalización de registros | Conversión de diversos formatos de registro a un esquema común para un análisis unificado |
| Análisis de línea de tiempo | Ordenamiento cronológico de eventos para reconstruir la secuencia del incidente |
| Integridad de registros | Verificación de que los registros no hayan sido alterados mediante hashes y cadena de custodia |
| Tipos de inicio de sesión | Categorización de Windows de los métodos de autenticación (2=interactivo, 3=red, 10=RDP) |
| Política de auditoría | Configuración del sistema que determina qué eventos se registran en los logs |
| Rotación de registros | Archivado automático de archivos de registro que afecta la disponibilidad de evidencia |
| Antiforense | Técnicas de atacantes para borrar o modificar registros y cubrir sus rastros |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| python-evtx | Biblioteca de Python para analizar archivos de registro de eventos EVTX de Windows |
| evtxexport | Utilidad de línea de comandos para exportación de EVTX de libevtx |
| LogParser | Motor de consultas similar a SQL de Microsoft para registros de Windows |
| ausearch | Utilidad de búsqueda en registros de auditoría de Linux |
| jq | Herramienta de consulta JSON para analizar formatos de registro estructurados |
| ELK Stack | Elasticsearch, Logstash, Kibana para agregación y visualización de registros |
| Chainsaw | Herramienta de análisis de registros de eventos de Windows basada en Sigma |
| Hayabusa | Generador rápido de líneas de tiempo forenses para registros de eventos de Windows |

## Escenarios Comunes

**Escenario 1: Detección de Ataque de Fuerza Bruta**
Filtrar `Security.evtx` por Event ID 4625 (inicios de sesión fallidos), agrupar por IP de origen y cuenta objetivo, identificar patrones de fallos sucesivos rápidos, encontrar el inicio de sesión exitoso (4624) que siguió y rastrear la actividad posterior de la cuenta comprometida.

**Escenario 2: Investigación de Amenaza Interna**
Recopilar todas las fuentes de registros de la estación de trabajo del sospechoso y de los servidores accedidos, correlacionar los eventos de acceso a archivos con los eventos de autenticación, construir una línea de tiempo del acceso a datos fuera del horario laboral e identificar transferencias de datos a medios externos o almacenamiento en la nube.

**Escenario 3: Compromiso de Aplicación Web**
Analizar los registros de acceso del servidor web en busca de patrones de SQLi, XSS y directory traversal, identificar la IP del ataque y la línea de tiempo, correlacionar con los registros de la aplicación para verificar la explotación exitosa y rastrear la actividad posterior a la explotación a través de los registros del sistema y de autenticación.

**Escenario 4: Línea de Tiempo de Incidente de Ransomware**
Identificar la ejecución inicial mediante eventos de creación de procesos (4688), rastrear la escalada de privilegios mediante la instalación de servicios (4697), mapear el movimiento lateral a través de inicios de sesión de red (4624 Tipo 3), identificar el inicio del cifrado a partir de la actividad del sistema de archivos y encontrar el IoC más temprano para acotar la remediación.

## Formato de Salida

```
Log Analysis Summary:
  Investigation Period: 2024-01-15 00:00 to 2024-01-20 23:59 UTC
  Total Events Analyzed: 894,567
  Log Sources: 6 (3 Windows, 3 Linux)

  Critical Events:
    Failed Logons:       1,234 (from 5 unique IPs)
    Successful Logons:   456 (3 anomalous)
    Account Changes:     12 (1 unauthorized admin creation)
    Process Creations:   8,234 (15 suspicious)
    Log Clearings:       2 (Security log cleared at 2024-01-18 03:00 UTC)
    Service Installs:    3 (1 unknown service)

  Attack Timeline:
    2024-01-15 14:32 - Initial access via RDP brute force
    2024-01-15 14:45 - Admin account "svcbackup" created
    2024-01-16 02:15 - Lateral movement to 3 servers
    2024-01-17 03:00 - Data staging in C:\ProgramData\temp\
    2024-01-18 01:30 - 4.2 GB exfiltrated to 185.x.x.x
    2024-01-18 03:00 - Security logs cleared

  Report: /cases/case-2024-001/analysis/log_analysis_report.txt
```
