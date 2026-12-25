---
name: detección-de-movimiento-lateral-en-red
description: 'Identifica técnicas de movimiento lateral en redes empresariales analizando
  registros de autenticación, flujos de red, tráfico SMB y sesiones RDP usando Zeek,
  Velociraptor y reglas de correlación SIEM para detectar atacantes moviéndose entre
  sistemas.

  '
domain: ciberseguridad
subdomain: seguridad-de-red
tags:
- seguridad-de-red
- movimiento-lateral
- detección-de-amenazas
- siem
- pass-the-hash
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Network Traffic Community Deviation
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1046
- T1040
- T1557
- T1071
- T1021
---
# Detección de Movimiento Lateral en Red

## Cuándo Usar

- Monitorear redes empresariales en busca de patrones de movimiento lateral post-compromiso (pass-the-hash, saltos RDP, PsExec)
- Construir reglas de detección y alertas en SIEM para técnicas comunes de movimiento lateral de MITRE ATT&CK (T1021, T1570)
- Investigar sospechas de brechas analizando patrones de autenticación y conexiones de red entre hosts internos
- Cazar patrones anómalos de tráfico este-oeste que indiquen un atacante pivoteando a través de la red
- Validar que la segmentación de red y los controles de acceso limiten eficazmente las rutas de movimiento lateral

**No usar** como sustituto de herramientas de detección y respuesta en endpoints (EDR), para monitorear solo tráfico norte-sur ignorando flujos internos ni sin conocimiento base de los patrones normales de comunicación interna.

## Requisitos Previos

- Monitoreo de seguridad de red desplegado en puntos de estrangulamiento internos (Zeek, Suricata o TAPs de red)
- Plataforma SIEM (Splunk, Elastic, Microsoft Sentinel) que recopile registros de eventos de seguridad de Windows, DNS y datos de flujo
- Reenvío de registros de eventos de Windows configurado para eventos de seguridad (4624, 4625, 4648, 4672, 4768, 4769)
- Línea base de patrones normales de autenticación y conexión interna
- Comprensión de las tácticas de Movimiento Lateral de MITRE ATT&CK (TA0008)

## Flujo de Trabajo

### Paso 1: Configurar la Recopilación de Registros para Detección de Movimiento Lateral

```bash
# Windows Event Logs to collect (via WEF or agent):
# Security Log:
#   4624 - Successful logon (Type 3=Network, Type 10=RemoteInteractive)
#   4625 - Failed logon
#   4648 - Logon using explicit credentials (RunAs, PsExec)
#   4672 - Special privileges assigned (admin logon)
#   4768 - Kerberos TGT request
#   4769 - Kerberos service ticket request
#   4776 - NTLM authentication (credential validation)
# System Log:
#   7045 - New service installed (PsExec indicator)
#   7036 - Service started/stopped

# Configure Windows Event Forwarding (WEF) subscription
# On the collector server (PowerShell):
# wecutil cs lateral-movement-subscription.xml

# Filebeat configuration for Windows Event Log shipping
cat > /etc/filebeat/modules.d/security.yml << 'EOF'
- module: system
  auth:
    enabled: true
    var.paths: ["/var/log/auth.log"]
  syslog:
    enabled: true

- module: zeek
  connection:
    enabled: true
    var.paths: ["/opt/zeek/logs/current/conn.log"]
  dns:
    enabled: true
    var.paths: ["/opt/zeek/logs/current/dns.log"]
  smb_mapping:
    enabled: true
    var.paths: ["/opt/zeek/logs/current/smb_mapping.log"]
  dce_rpc:
    enabled: true
    var.paths: ["/opt/zeek/logs/current/dce_rpc.log"]
EOF

# Zeek configuration for lateral movement detection
# Enable SMB, DCE-RPC, and Kerberos logging
cat >> /opt/zeek/share/zeek/site/local.zeek << 'EOF'
@load policy/protocols/smb
@load policy/protocols/conn/known-hosts
@load policy/protocols/conn/known-services
@load frameworks/intel/seen
EOF

sudo zeekctl deploy
```

### Paso 2: Construir Reglas de Detección para Técnicas Comunes de Movimiento Lateral

```yaml
# Splunk SPL queries for lateral movement detection

# 1. Detect PsExec usage (new service creation on remote hosts)
# index=wineventlog EventCode=7045 ServiceName="PSEXESVC" OR ServiceName="*psexec*"
# | stats count by ComputerName, ServiceName, ImagePath
# | where count > 0

# 2. Detect Pass-the-Hash (Type 3 logon with NTLM)
# index=wineventlog EventCode=4624 LogonType=3 AuthenticationPackageName="NTLM"
# | where TargetUserName!="ANONYMOUS LOGON" AND TargetUserName!="$"
# | stats count dc(ComputerName) as unique_hosts by TargetUserName, IpAddress
# | where unique_hosts > 3

# 3. Detect RDP lateral movement (Type 10 logon from internal IPs)
# index=wineventlog EventCode=4624 LogonType=10
# | where cidrmatch("10.0.0.0/8", IpAddress) OR cidrmatch("192.168.0.0/16", IpAddress)
# | stats count dc(ComputerName) as rdp_hosts by TargetUserName, IpAddress
# | where rdp_hosts > 2

# Elastic SIEM detection rules (KQL)
# event.code: "4624" and winlog.event_data.LogonType: "3"
#   and winlog.event_data.AuthenticationPackageName: "NTLM"
#   and not winlog.event_data.TargetUserName: *$
#   and source.ip: (10.0.0.0/8 or 172.16.0.0/12 or 192.168.0.0/16)
```

```bash
# Sigma rules for lateral movement detection
# Install sigma and convert to target SIEM format
pip3 install sigma-cli

cat > lateral_movement_pth.yml << 'EOF'
title: Pass-the-Hash Lateral Movement Detection
id: f8d98d6c-7a07-4d74-b064-dd4a3c244528
status: experimental
description: Detects network logon with NTLM authentication to multiple hosts
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
        LogonType: 3
        AuthenticationPackageName: NTLM
    filter:
        TargetUserName|endswith: '$'
    condition: selection and not filter
    timeframe: 15m
    count:
        field: ComputerName
        min: 3
        group-by: TargetUserName
level: high
tags:
    - attack.lateral_movement
    - attack.t1550.002
EOF

# Convert Sigma rule to Splunk SPL
sigma convert -t splunk lateral_movement_pth.yml

# Convert to Elastic query
sigma convert -t elasticsearch lateral_movement_pth.yml
```

### Paso 3: Detección a Nivel de Red con Zeek

```bash
# Detect SMB lateral movement (admin$ and c$ share access)
cat /opt/zeek/logs/current/smb_mapping.log | \
  zeek-cut ts id.orig_h id.resp_h path | \
  grep -iE "(admin\$|c\$|ipc\$)" | \
  sort -t$'\t' -k2 | uniq -c | sort -rn

# Detect hosts connecting to many internal hosts on port 445 (SMB spreading)
cat /opt/zeek/logs/current/conn.log | \
  zeek-cut ts id.orig_h id.resp_h id.resp_p | \
  awk '$4 == 445' | \
  awk '{print $2}' | sort | uniq -c | sort -rn | head -10

# Detect WMI lateral movement (DCE-RPC to IWbemServices)
cat /opt/zeek/logs/current/dce_rpc.log | \
  zeek-cut ts id.orig_h id.resp_h operation | \
  grep -i "wbem\|wmi" | sort | uniq -c | sort -rn

# Detect RDP connections between internal hosts
cat /opt/zeek/logs/current/conn.log | \
  zeek-cut ts id.orig_h id.resp_h id.resp_p duration | \
  awk '$4 == 3389 && $5 > 60' | \
  sort -t$'\t' -k2 | head -20

# Detect Kerberos ticket-granting anomalies
cat /opt/zeek/logs/current/kerberos.log | \
  zeek-cut ts id.orig_h id.resp_h client service success error_msg | \
  grep -v "true" | head -20

# Custom Zeek script for lateral movement detection
sudo tee /opt/zeek/share/zeek/site/custom-detections/lateral-movement.zeek << 'ZEEKEOF'
@load base/frameworks/notice
@load base/frameworks/sumstats

module LateralMovement;

export {
    redef enum Notice::Type += {
        SMB_Lateral_Spread,
        RDP_Lateral_Chain
    };
    const smb_host_threshold: count = 5 &redef;
    const smb_time_window: interval = 15min &redef;
}

event zeek_init()
{
    local r1 = SumStats::Reducer(
        $stream="lateral.smb",
        $apply=set(SumStats::UNIQUE)
    );

    SumStats::create([
        $name="detect-smb-lateral",
        $epoch=smb_time_window,
        $reducers=set(r1),
        $threshold_val(key: SumStats::Key, result: SumStats::Result) = {
            return result["lateral.smb"]$unique + 0.0;
        },
        $threshold=smb_host_threshold + 0.0,
        $threshold_crossed(key: SumStats::Key, result: SumStats::Result) = {
            NOTICE([
                $note=SMB_Lateral_Spread,
                $msg=fmt("Host %s connected to %d SMB hosts in %s",
                         key$str, result["lateral.smb"]$unique, smb_time_window),
                $identifier=key$str
            ]);
        }
    ]);
}

event connection_state_remove(c: connection)
{
    if ( c$id$resp_p == 445/tcp && c$id$resp_h in Site::local_nets )
    {
        SumStats::observe("lateral.smb",
            [$str=cat(c$id$orig_h)],
            [$str=cat(c$id$resp_h)]
        );
    }
}
ZEEKEOF

sudo zeekctl deploy
```

### Paso 4: Caza de Amenazas para Indicadores de Movimiento Lateral

```bash
# Hunt for authentication anomalies in Windows logs
# Splunk query: Users authenticating from unusual source hosts
# index=wineventlog EventCode=4624 LogonType=3
# | stats values(IpAddress) as source_ips dc(IpAddress) as source_count by TargetUserName
# | where source_count > 5
# | sort -source_count

# Hunt for service accounts used interactively
# index=wineventlog EventCode=4624 (LogonType=2 OR LogonType=10)
# | where match(TargetUserName, "^svc-.*")
# | table _time ComputerName TargetUserName IpAddress LogonType

# Network flow analysis for lateral movement patterns
# Look for hosts that suddenly start communicating with many internal hosts
cat /opt/zeek/logs/current/conn.log | \
  zeek-cut ts id.orig_h id.resp_h | \
  awk '{
    key = $2
    targets[key][$3] = 1
  }
  END {
    for (src in targets) {
      count = 0
      for (dst in targets[src]) count++
      if (count > 20) print src, count
    }
  }' | sort -k2 -rn

# Detect credential dumping artifacts (large LSASS reads)
# Look for connections from hosts that suddenly pivot
cat /opt/zeek/logs/current/conn.log | \
  zeek-cut ts id.orig_h id.resp_h id.resp_p orig_bytes | \
  awk '$4 == 445 && $5 > 10000000' | sort -t$'\t' -k5 -rn

# Timeline analysis: map the attack path
# index=wineventlog (EventCode=4624 OR EventCode=7045)
# | eval stage=case(
#     EventCode=4624 AND LogonType=3, "Network Logon",
#     EventCode=4624 AND LogonType=10, "RDP Logon",
#     EventCode=7045, "Service Creation"
#   )
# | timechart span=5m count by stage
```

### Paso 5: Respuesta Automatizada y Contención

```bash
# SOAR playbook for lateral movement response (pseudocode)
# When lateral movement alert triggers:

# 1. Enrich the alert with context
# - Query AD for user group membership and role
# - Check if source IP is a known admin workstation
# - Look up recent vulnerability scan results for affected hosts

# 2. Automated containment actions
# Option A: Isolate the host via switch port shutdown
# ssh admin@switch "conf t; interface Gi1/0/5; shutdown"

# Option B: Quarantine via VLAN change (less disruptive)
# ssh admin@switch "conf t; interface Gi1/0/5; switchport access vlan 999"

# Option C: Block at firewall
sudo iptables -I FORWARD -s 10.10.5.23 -j DROP

# 3. Disable the compromised account
# PowerShell: Disable-ADAccount -Identity compromised_user

# 4. Force password reset
# PowerShell: Set-ADAccountPassword -Identity compromised_user -Reset

# 5. Collect forensic evidence before full containment
# velociraptor artifact collect Windows.KapeFiles.Targets --target BasicCollection
```

### Paso 6: Construir un Panel de Detección

```bash
# Elastic Kibana dashboard queries for lateral movement monitoring

# Panel 1: Authentication heatmap (source vs destination)
# Aggregation: Terms on source.ip (rows) and destination.ip (columns)
# Metric: Count of event.code:4624

# Panel 2: SMB connections between internal hosts
# Filter: destination.port:445 and source.ip:10.0.0.0/8
# Aggregation: Top 20 source IPs by unique destination count

# Panel 3: RDP sessions timeline
# Filter: destination.port:3389 and event.code:4624 and winlog.event_data.LogonType:10
# Visualization: Timeline by source.ip

# Panel 4: New service installations
# Filter: event.code:7045
# Aggregation: Terms on winlog.event_data.ServiceName

# Panel 5: Failed authentication spike detection
# Filter: event.code:4625
# Aggregation: Date histogram with anomaly detection

# Export Kibana dashboard
# curl -X GET "elastic-siem:5601/api/saved_objects/_export" \
#   -H "kbn-xsrf: true" \
#   -d '{"type":"dashboard","objects":[{"id":"lateral-movement-dashboard","type":"dashboard"}]}' \
#   > lateral_movement_dashboard.ndjson
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Movimiento Lateral** | Táctica de MITRE ATT&CK (TA0008) que describe las técnicas usadas por los atacantes para moverse por una red desde un sistema comprometido a otro |
| **Pass-the-Hash (T1550.002)** | Uso de hashes NTLM capturados para autenticarse en sistemas remotos sin conocer la contraseña en texto plano |
| **PsExec (T1569.002)** | Herramienta de ejecución remota de servicios que crea un servicio temporal en el sistema objetivo, detectable mediante el Event ID 7045 |
| **Tráfico Este-Oeste** | Comunicación de red entre sistemas internos (a diferencia del tráfico norte-sur entre redes internas y externas) |
| **Anomalía de Autenticación** | Desviación de los patrones base de autenticación, como un usuario iniciando sesión en sistemas a los que nunca había accedido |
| **Kerberoasting (T1558.003)** | Solicitud de tickets de servicio Kerberos para cuentas de servicio con el fin de descifrarlos fuera de línea, detectable mediante anomalías en el Event ID 4769 |

## Herramientas y Sistemas

- **Zeek**: Monitor de seguridad de red que genera registros SMB, Kerberos, DCE-RPC y de conexión para análisis de movimiento lateral
- **Splunk/Elastic SIEM**: Plataformas de agregación de registros para correlacionar eventos de autenticación, flujos de red y creación de servicios en toda la empresa
- **Sigma**: Formato de reglas de detección independiente del proveedor para escribir reglas portables de movimiento lateral entre plataformas SIEM
- **Velociraptor**: Herramienta de forense de endpoints para recopilar evidencia de hosts involucrados en cadenas de movimiento lateral
- **BloodHound**: Herramienta de análisis de rutas de ataque de Active Directory para identificar posibles vías de movimiento lateral antes de que los atacantes las exploten

## Escenarios Comunes

### Escenario: Detección del Movimiento Lateral de un Operador de Ransomware

**Contexto**: El SOC recibe una alerta por creación de servicio PsExec en un servidor de archivos (`10.10.20.15`) a las 2:00 AM. La alerta inicia una investigación de movimiento lateral. La organización cuenta con monitoreo de red Zeek y reenvío de registros de eventos de Windows a Splunk.

**Enfoque**:
1. Consultar Splunk para el Event ID 7045 (creación de servicio) en `10.10.20.15` para confirmar la ejecución de PsExec e identificar la IP de origen (`10.10.5.23`)
2. Rastrear el historial de autenticación de `10.10.5.23`: encontrar inicios de sesión Event ID 4624 Tipo 3 y descubrir que el host se autenticó en 8 servidores en la última hora mediante NTLM (patrón pass-the-hash)
3. Revisar `conn.log` de Zeek para `10.10.5.23`: identificar conexiones SMB (puerto 445) hacia 12 hosts internos y grandes transferencias de archivos hacia una IP externa
4. Construir la línea de tiempo del ataque: compromiso inicial por phishing a la 1:15 AM, volcado de credenciales a la 1:25 AM, movimiento lateral a 8 servidores entre 1:30 y 2:00 AM
5. Identificar todos los hosts comprometidos rastreando las cadenas de autenticación: `10.10.5.23 -> 10.10.20.15 -> 10.10.20.16 -> 10.10.20.17`
6. Contener poniendo en cuarentena todos los hosts identificados en la VLAN 999, deshabilitando la cuenta comprometida y bloqueando la IP externa de C2
7. Reportar la cadena completa del ataque con línea de tiempo, hosts afectados y brechas de detección

**Errores Frecuentes**:
- Investigar únicamente la alerta individual en lugar de rastrear toda la cadena de movimiento lateral en todos los hosts
- No comprobar mecanismos de persistencia en cada host comprometido antes de declarar la contención
- Depender exclusivamente de registros de eventos de Windows sin correlacionar datos de flujo de red, perdiendo movimiento lateral por herramientas que no generan eventos de Windows
- No establecer una línea base de patrones normales de autenticación interna, imposibilitando la detección de anomalías

## Formato de Salida

```
## Lateral Movement Investigation Report

**Case ID**: IR-2024-0312
**Initial Alert**: PsExec on 10.10.20.15 at 02:00 UTC
**Investigation Period**: 2024-03-15 01:00 to 03:00 UTC

### Attack Timeline

| Time (UTC) | Source | Destination | Technique | Evidence |
|------------|--------|-------------|-----------|----------|
| 01:15 | External | 10.10.5.23 | Initial Access (Phishing) | Email log + HTTP download |
| 01:25 | 10.10.5.23 | Local | Credential Dumping | LSASS access (Sysmon EID 10) |
| 01:32 | 10.10.5.23 | 10.10.20.15 | Pass-the-Hash (SMB) | EID 4624 Type 3 NTLM |
| 01:38 | 10.10.5.23 | 10.10.20.16 | PsExec | EID 7045 + Zeek SMB |
| 01:45 | 10.10.20.16 | 10.10.20.17 | RDP | EID 4624 Type 10 |
| 02:00 | 10.10.20.17 | 10.10.20.15 | PsExec (triggered alert) | EID 7045 |
| 02:10 | 10.10.5.23 | 203.0.113.50 | Data Exfiltration | Zeek conn.log 2.3 GB |

### Affected Systems
- 10.10.5.23 (workstation-045) - Initial compromise
- 10.10.20.15 (file-server-01) - Data accessed
- 10.10.20.16 (app-server-02) - Pivoted through
- 10.10.20.17 (db-server-01) - Final target

### Detection Gaps
1. Initial phishing email not blocked by email gateway
2. Credential dumping not detected (no LSASS monitoring)
3. 30-minute gap between first lateral movement and alert
```
