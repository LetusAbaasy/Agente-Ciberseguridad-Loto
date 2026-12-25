---
name: extracting-windows-event-logs-artifacts
description: 'Extrae, analiza y procesa registros de eventos de Windows (EVTX) utilizando Chainsaw, Hayabusa y EvtxECmd para detectar movimiento lateral, persistencia y escalamiento de privilegios.'
domain: cybersecurity
subdomain: digital-forensics
tags:
- forensics
- windows-event-logs
- evtx
- chainsaw
- hayabusa
- sigma-rules
- incident-response
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1005
- T1074
- T1119
- T1070
- T1021
---

# Extracción de Artefactos de Registros de Eventos de Windows

## Cuándo Usar
- Al investigar incidentes de seguridad en sistemas Windows mediante el análisis de registros de eventos
- Para detectar movimiento lateral, escalamiento de privilegios y mecanismos de persistencia
- Al realizar threat hunting sobre datos de registros de eventos de Windows
- Durante auditorías de cumplimiento que requieran revisión de eventos de autenticación y acceso
- Al construir líneas de tiempo forenses a partir de la actividad del sistema Windows

## Requisitos Previos
- Archivos de registro de eventos de Windows (formato EVTX) de una imagen forense o sistema en vivo
- Chainsaw, Hayabusa o EvtxECmd para análisis y detección
- Reglas Sigma para detección automatizada de amenazas
- Comprensión de los Event IDs críticos de Windows
- Python con la biblioteca `python-evtx` o `evtx` para análisis personalizado
- PowerShell para análisis en sistemas en vivo (si aplica)

## Flujo de Trabajo

### Paso 1: Recopilar Archivos de Registro de Eventos de Windows

```bash
# Extract EVTX files from forensic image
mount -o ro,loop,offset=$((2048*512)) /cases/case-2024-001/images/evidence.dd /mnt/evidence

mkdir -p /cases/case-2024-001/evtx/
cp /mnt/evidence/Windows/System32/winevt/Logs/*.evtx /cases/case-2024-001/evtx/

# Key event logs to prioritize
# Security.evtx - Authentication, authorization, audit events
# System.evtx - System services, drivers, hardware events
# Application.evtx - Application errors and events
# Microsoft-Windows-Sysmon%4Operational.evtx - Detailed process/network monitoring
# Microsoft-Windows-PowerShell%4Operational.evtx - PowerShell activity
# Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx - RDP sessions
# Microsoft-Windows-TaskScheduler%4Operational.evtx - Scheduled tasks
# Microsoft-Windows-WinRM%4Operational.evtx - Windows Remote Management
# Microsoft-Windows-Bits-Client%4Operational.evtx - BITS transfers
# Microsoft-Windows-Windows Defender%4Operational.evtx - AV detections

# List available log files and sizes
ls -lhS /cases/case-2024-001/evtx/ | head -20

# Hash for integrity
sha256sum /cases/case-2024-001/evtx/*.evtx > /cases/case-2024-001/evtx/evtx_hashes.txt
```

### Paso 2: Ejecutar Chainsaw para Detección Basada en Sigma

```bash
# Install Chainsaw
wget https://github.com/WithSecureLabs/chainsaw/releases/latest/download/chainsaw_all_platforms+rules.zip
unzip chainsaw_all_platforms+rules.zip -d /opt/chainsaw

# Run Chainsaw with bundled Sigma rules
/opt/chainsaw/chainsaw hunt /cases/case-2024-001/evtx/ \
   -s /opt/chainsaw/sigma/rules/ \
   --mapping /opt/chainsaw/mappings/sigma-event-logs-all.yml \
   --output /cases/case-2024-001/analysis/chainsaw_results.txt

# Run with CSV output for easier analysis
/opt/chainsaw/chainsaw hunt /cases/case-2024-001/evtx/ \
   -s /opt/chainsaw/sigma/rules/ \
   --mapping /opt/chainsaw/mappings/sigma-event-logs-all.yml \
   --csv \
   --output /cases/case-2024-001/analysis/chainsaw_results/

# Run with JSON output
/opt/chainsaw/chainsaw hunt /cases/case-2024-001/evtx/ \
   -s /opt/chainsaw/sigma/rules/ \
   --mapping /opt/chainsaw/mappings/sigma-event-logs-all.yml \
   --json \
   --output /cases/case-2024-001/analysis/chainsaw_results.json

# Search for specific keywords
/opt/chainsaw/chainsaw search /cases/case-2024-001/evtx/ \
   -s "mimikatz" --json

# Search for specific event IDs
/opt/chainsaw/chainsaw search /cases/case-2024-001/evtx/ \
   -e 4688 --json | head -100
```

### Paso 3: Ejecutar Hayabusa para Generación Rápida de Línea de Tiempo

```bash
# Install Hayabusa
wget https://github.com/Yamato-Security/hayabusa/releases/latest/download/hayabusa-linux-x64-musl.zip
unzip hayabusa-linux-x64-musl.zip -d /opt/hayabusa

# Generate CSV timeline with all detection rules
/opt/hayabusa/hayabusa csv-timeline \
   -d /cases/case-2024-001/evtx/ \
   -o /cases/case-2024-001/analysis/hayabusa_timeline.csv \
   -p verbose

# Generate JSON timeline
/opt/hayabusa/hayabusa json-timeline \
   -d /cases/case-2024-001/evtx/ \
   -o /cases/case-2024-001/analysis/hayabusa_timeline.json

# Run with only critical and high severity detections
/opt/hayabusa/hayabusa csv-timeline \
   -d /cases/case-2024-001/evtx/ \
   -o /cases/case-2024-001/analysis/hayabusa_critical.csv \
   -p verbose \
   --min-level critical

# Generate detection summary (metrics)
/opt/hayabusa/hayabusa metrics \
   -d /cases/case-2024-001/evtx/ \
   -o /cases/case-2024-001/analysis/hayabusa_metrics.csv

# Logon summary
/opt/hayabusa/hayabusa logon-summary \
   -d /cases/case-2024-001/evtx/ \
   -o /cases/case-2024-001/analysis/logon_summary.csv
```

### Paso 4: Analizar Event IDs Críticos Específicos

```bash
# Extract authentication events with python-evtx
pip install evtx

python3 << 'PYEOF'
import json
from evtx import PyEvtxParser

parser = PyEvtxParser("/cases/case-2024-001/evtx/Security.evtx")

# Critical Event IDs mapping
critical_events = {
    '4624': 'Successful Logon',
    '4625': 'Failed Logon',
    '4634': 'Logoff',
    '4648': 'Explicit Credential Logon',
    '4672': 'Special Privileges Assigned',
    '4688': 'Process Created',
    '4689': 'Process Exited',
    '4697': 'Service Installed',
    '4698': 'Scheduled Task Created',
    '4720': 'User Account Created',
    '4724': 'Password Reset Attempted',
    '4728': 'Member Added to Global Group',
    '4732': 'Member Added to Local Group',
    '4756': 'Member Added to Universal Group',
    '1102': 'Audit Log Cleared',
    '4688': 'New Process Created'
}

results = {eid: [] for eid in critical_events}

for record in parser.records_json():
    data = json.loads(record['data'])
    event_id = str(data['Event']['System']['EventID'])

    if event_id in critical_events:
        event_data = data['Event'].get('EventData', {})
        results[event_id].append({
            'timestamp': data['Event']['System']['TimeCreated']['#attributes']['SystemTime'],
            'event_id': event_id,
            'description': critical_events[event_id],
            'data': event_data
        })

# Print summary
for eid, events in results.items():
    if events:
        print(f"\n[{eid}] {critical_events[eid]}: {len(events)} events")
        for e in events[:3]:
            print(f"  {e['timestamp']}: {json.dumps(e['data'], default=str)[:200]}")
        if len(events) > 3:
            print(f"  ... and {len(events)-3} more")

# Save full results
with open('/cases/case-2024-001/analysis/critical_events.json', 'w') as f:
    json.dump(results, f, indent=2, default=str)
PYEOF
```

### Paso 5: Detectar Patrones de Ataque Específicos

```bash
# Detect Pass-the-Hash (Logon Type 9 with NTLM)
python3 << 'PYEOF'
import json
from evtx import PyEvtxParser

parser = PyEvtxParser("/cases/case-2024-001/evtx/Security.evtx")

print("=== PASS-THE-HASH INDICATORS ===")
print("Looking for: Event 4624, Logon Type 9, NTLM authentication\n")

for record in parser.records_json():
    data = json.loads(record['data'])
    event_id = str(data['Event']['System']['EventID'])

    if event_id == '4624':
        event_data = data['Event'].get('EventData', {})
        logon_type = str(event_data.get('LogonType', ''))
        auth_package = str(event_data.get('AuthenticationPackageName', ''))
        logon_process = str(event_data.get('LogonProcessName', ''))

        # Pass-the-Hash indicators
        if logon_type == '9' and 'NTLM' in auth_package:
            timestamp = data['Event']['System']['TimeCreated']['#attributes']['SystemTime']
            target = event_data.get('TargetUserName', 'Unknown')
            source_ip = event_data.get('IpAddress', 'N/A')
            print(f"  [{timestamp}] PtH: User={target}, IP={source_ip}, Auth={auth_package}")

        # Network logon with NTLM (lateral movement)
        if logon_type == '3' and 'NTLM' in auth_package:
            timestamp = data['Event']['System']['TimeCreated']['#attributes']['SystemTime']
            target = event_data.get('TargetUserName', 'Unknown')
            source_ip = event_data.get('IpAddress', 'N/A')
            workstation = event_data.get('WorkstationName', 'N/A')
            print(f"  [{timestamp}] Network NTLM: User={target}, IP={source_ip}, WS={workstation}")
PYEOF

# Detect log clearing / anti-forensics
python3 << 'PYEOF'
import json
from evtx import PyEvtxParser

for log_file in ['Security.evtx', 'System.evtx']:
    path = f"/cases/case-2024-001/evtx/{log_file}"
    try:
        parser = PyEvtxParser(path)
        for record in parser.records_json():
            data = json.loads(record['data'])
            event_id = str(data['Event']['System']['EventID'])
            if event_id in ('1102', '104'):  # Security log cleared, System log cleared
                timestamp = data['Event']['System']['TimeCreated']['#attributes']['SystemTime']
                print(f"LOG CLEARED: [{timestamp}] EventID {event_id} in {log_file}")
    except Exception as e:
        print(f"Error parsing {log_file}: {e}")
PYEOF
```

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| Formato EVTX | Formato binario basado en XML para registros de eventos de Windows introducido en Vista/Server 2008 |
| Event ID | Identificador numérico para tipos específicos de eventos (p. ej., 4624 = inicio de sesión exitoso) |
| Tipos de inicio de sesión | Clasificación de métodos de autenticación (2=interactivo, 3=red, 10=RDP) |
| Reglas Sigma | Firmas de detección genéricas que se traducen a consultas específicas de SIEM/registros |
| Sysmon | Controlador de monitoreo de sistema de Microsoft que ofrece eventos detallados de procesos y red |
| Política de auditoría | Configuraciones GPO que controlan qué eventos registra Windows |
| Reenvío de eventos (WEF) | Mecanismo de Windows para la recolección centralizada de registros de eventos |
| Canales EVTX | Archivos de registro separados para diferentes categorías de eventos y aplicaciones |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Chainsaw | Herramienta de análisis EVTX y threat hunting basada en Sigma |
| Hayabusa | Generador rápido de líneas de tiempo forenses para registros de eventos de Windows |
| EvtxECmd | Analizador EVTX de línea de comandos de Eric Zimmerman con salida CSV/JSON |
| python-evtx | Biblioteca de Python para análisis de archivos EVTX |
| LogParser | Motor de consultas tipo SQL de Microsoft para registros de Windows |
| Event Log Explorer | Herramienta GUI para explorar y analizar archivos EVTX |
| KAPE | Recolección automatizada de triaje que incluye registros de eventos |
| Velociraptor | Agente de endpoint con artefactos de recolección y búsqueda EVTX |

## Escenarios Comunes

**Escenario 1: Detección de Movimiento Lateral**
Filtrar por el Evento 4624 con Logon Type 3 (red) y Type 10 (RDP), identificar pares origen-destino inusuales, revisar el Evento 4648 (credenciales explícitas) que indica *pass-the-hash* y correlacionar con eventos de creación de procesos (4688) en los sistemas destino.

**Escenario 2: Detección de Escalamiento de Privilegios**
Buscar el Evento 4672 (privilegios especiales asignados) para usuarios inesperados, verificar los Eventos 4728/4732 (cambios de membresía en grupos) que añadan usuarios a grupos de administradores, buscar el Evento 4697 (servicio instalado) indicando nuevo acceso a nivel de sistema y correlacionar con 4720 (creación de cuenta).

**Escenario 3: Detección de Ataques con PowerShell**
Analizar el registro operativo de PowerShell para *Script Block Logging* (Evento 4104), buscar comandos codificados en el Evento 4688 (creación de procesos con línea de comandos), detectar intentos de omisión de AMSI e identificar *download cradles* e invocación de herramientas de ataque conocidas.

**Escenario 4: Reconstrucción de Incidente de Ransomware**
Construir la línea de tiempo comenzando por el acceso inicial (4624 desde IP externa), rastrear el escalamiento de privilegios mediante cambios en grupos, identificar instalaciones de servicios para persistencia, hallar eventos de creación de procesos del ejecutable de cifrado y detectar eliminación de instantáneas de volumen en el registro System.

## Formato de Salida

```
Windows Event Log Analysis Summary:
  System: DC01.corp.local (Windows Server 2019)
  Log Files Analyzed: 15 EVTX files
  Total Events: 2,456,789
  Analysis Period: 2024-01-10 to 2024-01-20

  Chainsaw Detections:
    Critical:  12 (Mimikatz usage, PsExec, log clearing)
    High:      34 (Network NTLM logons, encoded PowerShell)
    Medium:    89 (Unusual service installations, scheduled tasks)
    Low:       234 (Informational)

  Hayabusa Timeline:
    Total Alerts: 369
    Unique Rules Triggered: 45
    Top Rules:
      - Suspicious NTLM Authentication (34 hits)
      - PowerShell Download Cradle (12 hits)
      - Service Installation Suspicious Path (8 hits)

  Critical Findings:
    2024-01-15 14:32 - RDP brute force (234 failed, 1 success from 203.0.113.45)
    2024-01-15 14:45 - Admin account created (svcbackup) - Event 4720
    2024-01-16 02:30 - PsExec service installed on DC01 - Event 4697
    2024-01-18 03:00 - Security log cleared - Event 1102

  Reports:
    Chainsaw: /analysis/chainsaw_results/
    Hayabusa: /analysis/hayabusa_timeline.csv
    Critical Events: /analysis/critical_events.json
```
