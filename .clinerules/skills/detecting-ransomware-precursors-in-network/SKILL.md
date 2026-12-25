---
name: deteccion-de-precursores-de-ransomware-en-red
description: 'Detecta indicadores tempranos de ransomware en el tráfico de red antes
  de que comience el cifrado, incluida la actividad de intermediarios de acceso inicial
  (IAB), balizas (beaconing) de comando y control, recolección de credenciales, escaneo
  de reconocimiento y comportamiento de preparación (staging). Utiliza herramientas
  de detección de red (Zeek, Suricata, Arkime), reglas de correlación SIEM y fuentes
  de inteligencia de amenazas para identificar patrones precursores de ransomware
  como balizas de Cobalt Strike, firmas de red de Mimikatz e intentos de fuerza bruta
  RDP. Se activa para solicitudes relacionadas con detección previa a ransomware, indicadores
  de ransomware basados en red o monitoreo de alerta temprana de ransomware.

  '
domain: ciberseguridad
subdomain: defensa-contra-ransomware
tags:
- ransomware
- deteccion
- seguridad-de-red
- respuesta-a-incidentes
- defensa
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1078
- T1190
- T1059
- T1003
- T1110
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - monetization
  techniques:
  - id: T1110
    name: Brute Force
    tactic: initial-access
    source: attack
  - id: T1219
    name: Remote Access Tools
    tactic: positioning
    source: attack
  - id: T1650
    name: Acquire Access
    tactic: resource-development
    source: attack
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
---
# Detección de precursores de ransomware en el tráfico de red

## Cuándo usar

- Al crear reglas de detección para actividad de red previa al ransomware (el tiempo promedio desde el despliegue de Cobalt Strike hasta el cifrado es de 17 minutos)
- Al monitorear indicadores de intermediarios de acceso inicial (IAB) que preceden al despliegue de ransomware
- Al crear reglas de correlación SIEM que encadenen múltiples eventos precursores en alertas de alta confianza
- Al ajustar sistemas de detección de red para distinguir la preparación de ransomware de la actividad administrativa normal
- Al investigar patrones de red sospechosos que puedan indicar que operadores de ransomware han establecido un punto de apoyo

**No usar** para respuesta posterior al cifrado (consulte recovering-from-ransomware-attack). Esta habilidad se centra en la ventana de detección previa al cifrado donde la contención puede evitar la pérdida de datos.

## Prerrequisitos

- Plataforma de detección de red (Zeek/Bro, Suricata o Arkime/Moloch) desplegada en puertos TAP o SPAN de red
- Plataforma SIEM (Splunk, Elastic Security, Microsoft Sentinel o QRadar) que ingiera registros de red
- Fuentes de inteligencia de amenazas que cubran IOC de ransomware (CISA, abuse.ch, OTX, MISP)
- Datos de flujo de red (NetFlow/IPFIX) de enrutadores y firewalls centrales
- Registro de consultas DNS de los resolutores internos
- Capacidad de captura completa de paquetes para la investigación de incidentes

## Flujo de trabajo

### Paso 1: Identificar las fases de la cadena de ataque del ransomware en el tráfico de red

Mapear los indicadores observables en la red para cada fase previa al cifrado:

| Fase de la cadena de ataque | Indicadores de red | Fuente de detección |
|-----------------------------|--------------------|---------------------|
| Acceso inicial | Fuerza bruta RDP, relleno de credenciales VPN, devolución de llamada de phishing | Registros de firewall, IDS, registros de proxy |
| Establecimiento de C2 | Balizas de Cobalt Strike (HTTPS/DNS), devoluciones de llamada de Sliver/Brute Ratel | Registros SSL/HTTP de Zeek, registros DNS |
| Recolección de credenciales | Retransmisión NTLM, Kerberoasting, tráfico DCSync | Registros Kerberos/NTLM de Zeek, registros de DC |
| Reconocimiento | Escaneo interno de puertos, enumeración de AD (LDAP/SMB) | conn.log de Zeek, datos de flujo |
| Movimiento lateral | Tráfico de PsExec/WMI/WinRM, pivoteo RDP, copias de archivos SMB | Registros SMB/DCE-RPC de Zeek |
| Preparación (staging) | Agregación de datos, creación de archivos comprimidos, preparación de carga a la nube | Registros de proxy, registros DNS, DLP |

### Paso 2: Desplegar reglas de detección de red

**Reglas de Suricata para precursores comunes de ransomware:**

```yaml
# Cobalt Strike default HTTPS beacon profile detection
alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"RANSOMWARE PRECURSOR - Cobalt Strike Default TLS Certificate"; tls.cert_subject; content:"Major Cobalt Strike"; sid:3000001; rev:1;)

# Cobalt Strike DNS beacon
alert dns $HOME_NET any -> any 53 (msg:"RANSOMWARE PRECURSOR - Cobalt Strike DNS Beacon Pattern"; dns.query; pcre:"/^[a-z0-9]{3}\.[a-z]{4,8}\./"; threshold:type both, track by_src, count 50, seconds 60; sid:3000002; rev:1;)

# Mimikatz network signature (DCSync - DRS GetNCChanges)
alert tcp $HOME_NET any -> $HOME_NET 135 (msg:"RANSOMWARE PRECURSOR - Possible DCSync/Mimikatz"; content:"|05 00 0b|"; offset:0; depth:3; content:"|e3 51 4d 2b 4b 47 15 d2|"; sid:3000003; rev:1;)

# Internal network scanning (many connections, few bytes)
alert tcp $HOME_NET any -> $HOME_NET any (msg:"RANSOMWARE PRECURSOR - Internal Port Scan"; flags:S; threshold:type both, track by_src, count 100, seconds 10; sid:3000004; rev:1;)

# PsExec service installation over SMB
alert tcp $HOME_NET any -> $HOME_NET 445 (msg:"RANSOMWARE PRECURSOR - PsExec Service Install"; content:"|ff|SMB"; content:"PSEXESVC"; nocase; sid:3000005; rev:1;)

# RDP brute force from internal host (lateral movement)
alert tcp $HOME_NET any -> $HOME_NET 3389 (msg:"RANSOMWARE PRECURSOR - Internal RDP Brute Force"; flow:to_server,established; threshold:type both, track by_src, count 20, seconds 60; sid:3000006; rev:1;)

# Large SMB file transfer (data staging)
alert tcp $HOME_NET any -> $HOME_NET 445 (msg:"RANSOMWARE PRECURSOR - Large SMB Transfer Possible Staging"; flow:to_server,established; dsize:>60000; threshold:type both, track by_src, count 100, seconds 300; sid:3000007; rev:1;)
```

**Scripts de Zeek para detección basada en comportamiento:**

```zeek
# detect_ransomware_precursors.zeek
# Detect high volume of failed SMB connections (credential testing)

@load base/protocols/smb

module RansomwarePrecursor;

export {
    redef enum Notice::Type += {
        SMB_Brute_Force,
        Suspicious_Internal_Scan,
        Excessive_DNS_Queries,
        SMB_Admin_Share_Access,
    };

    const smb_fail_threshold = 10 &redef;
    const scan_threshold = 50 &redef;
    const dns_query_threshold = 200 &redef;
}

global smb_fail_count: table[addr] of count &default=0 &create_expire=5min;
global conn_count: table[addr] of set[addr] &create_expire=1min;

event smb2_message(c: connection, hdr: SMB2::Header, is_orig: bool) {
    if (hdr$status != 0) {
        ++smb_fail_count[c$id$orig_h];
        if (smb_fail_count[c$id$orig_h] >= smb_fail_threshold) {
            NOTICE([$note=SMB_Brute_Force,
                    $msg=fmt("Host %s has %d failed SMB attempts", c$id$orig_h, smb_fail_count[c$id$orig_h]),
                    $src=c$id$orig_h,
                    $identifier=cat(c$id$orig_h)]);
        }
    }
}

event new_connection(c: connection) {
    if (c$id$orig_h in Site::local_nets && c$id$resp_h in Site::local_nets) {
        if (c$id$orig_h !in conn_count)
            conn_count[c$id$orig_h] = set();
        add conn_count[c$id$orig_h][c$id$resp_h];
        if (|conn_count[c$id$orig_h]| >= scan_threshold) {
            NOTICE([$note=Suspicious_Internal_Scan,
                    $msg=fmt("Host %s connected to %d internal hosts in 1 min", c$id$orig_h, |conn_count[c$id$orig_h]|),
                    $src=c$id$orig_h,
                    $identifier=cat(c$id$orig_h)]);
        }
    }
}
```

### Paso 3: Crear reglas de correlación SIEM

**Correlación de Splunk para cadena precursora de ransomware:**

```spl
| tstats count FROM datamodel=Network_Traffic
  WHERE earliest=-24h All_Traffic.dest_port IN (445, 135, 139, 3389, 5985, 5986)
    AND All_Traffic.src_ip IN 10.0.0.0/8
    AND All_Traffic.dest_ip IN 10.0.0.0/8
  BY All_Traffic.src_ip, All_Traffic.dest_port, _time span=1h
| stats dc(All_Traffic.dest_port) as port_count,
        values(All_Traffic.dest_port) as ports,
        count as total_conns
  BY All_Traffic.src_ip
| where port_count >= 3 AND total_conns > 50
| rename All_Traffic.src_ip as src_ip
| lookup threat_intel_ioc ip as src_ip OUTPUT threat_type
| eval risk_score = case(
    port_count >= 5 AND total_conns > 200, "CRITICAL",
    port_count >= 3 AND total_conns > 50, "HIGH",
    1=1, "MEDIUM")
| table src_ip, ports, port_count, total_conns, risk_score, threat_type
```

**Microsoft Sentinel KQL - Correlación de precursores de ransomware:**

```kql
let timeframe = 24h;
let RDPBruteForce = SecurityEvent
| where TimeGenerated > ago(timeframe)
| where EventID == 4625
| where LogonType == 10
| summarize FailedRDP = count() by TargetAccount, IpAddress, bin(TimeGenerated, 1h)
| where FailedRDP > 10;
let SuspiciousSMB = SecurityEvent
| where TimeGenerated > ago(timeframe)
| where EventID == 5145
| where ShareName has "ADMIN$" or ShareName has "C$" or ShareName has "IPC$"
| summarize AdminShareAccess = count() by SubjectUserName, IpAddress, bin(TimeGenerated, 1h)
| where AdminShareAccess > 5;
let ServiceInstalls = SecurityEvent
| where TimeGenerated > ago(timeframe)
| where EventID == 7045
| where ServiceName has_any ("PSEXESVC", "meterpreter", "beacon");
RDPBruteForce
| join kind=inner SuspiciousSMB on IpAddress
| project TimeGenerated, IpAddress, TargetAccount, FailedRDP, SubjectUserName, AdminShareAccess
| extend AlertTitle = "Ransomware Precursor: RDP Brute Force + Admin Share Access"
```

### Paso 4: Integrar inteligencia de amenazas

Configurar fuentes automatizadas de IOC para infraestructura de ransomware conocida:

```bash
# Download and update ransomware C2 blocklists
# abuse.ch Feodo Tracker (Cobalt Strike, TrickBot, BazarLoader C2s)
curl -s https://feodotracker.abuse.ch/downloads/ipblocklist.csv | \
  grep -v "^#" | cut -d, -f2 > /opt/threat-intel/feodo_ips.txt

# abuse.ch URLhaus (malware distribution URLs)
curl -s https://urlhaus.abuse.ch/downloads/csv_recent/ | \
  grep -v "^#" | cut -d, -f3 > /opt/threat-intel/urlhaus_urls.txt

# abuse.ch ThreatFox (ransomware IOCs)
curl -s https://threatfox.abuse.ch/export/csv/recent/ | \
  grep -i "ransomware" | cut -d, -f3 > /opt/threat-intel/ransomware_iocs.txt

# CISA Known Exploited Vulnerabilities (initial access vectors)
curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | \
  python3 -c "import json,sys; data=json.load(sys.stdin); [print(v['cveID'],v['vendorProject'],v['product']) for v in data['vulnerabilities'] if 'ransomware' in v.get('knownRansomwareCampaignUse','').lower()]"
```

### Paso 5: Establecer triaje y escalamiento de alertas

Definir procedimientos de triaje según el nivel de confianza del precursor:

| Tipo de alerta | Confianza | Tiempo de respuesta | Acción |
|----------------|-----------|---------------------|--------|
| Baliza de Cobalt Strike confirmada | Alta | 15 minutos | Aislar el host de inmediato, iniciar RI |
| DCSync/Kerberoasting desde no-DC | Alta | 15 minutos | Deshabilitar cuenta, aislar host, iniciar RI |
| Escaneo interno de puertos + acceso a recurso administrativo | Media-Alta | 30 minutos | Investigar host origen, revisar telemetría EDR |
| Fuerza bruta RDP desde host interno | Media | 1 hora | Verificar si es actividad administrativa legítima, revisar host |
| Volumen inusual de consultas DNS | Baja-Media | 4 horas | Comprobar túneles DNS, correlacionar con otras alertas |

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Precursor de ransomware** | Actividad de red que precede al cifrado de ransomware, incluida la comunicación C2, el movimiento lateral y la preparación de datos |
| **Tiempo de permanencia (Dwell Time)** | Tiempo entre el compromiso inicial y el despliegue del ransomware, con un promedio de 21 días pero a veces tan corto como 17 minutos |
| **Intermediario de acceso inicial (IAB)** | Actores de amenazas que venden acceso comprometido a redes a operadores de ransomware en mercados de la dark web |
| **Balizas (Beaconing)** | Devoluciones de llamada periódicas de C2 desde implantes (Cobalt Strike, Sliver) que pueden detectarse analizando patrones de temporización de conexiones |
| **Kerberoasting** | Técnica de recolección de credenciales que solicita tickets de servicio Kerberos para descifrado sin conexión, detectable mediante patrones inusuales de TGS-REQ |
| **DCSync** | Técnica que utiliza Directory Replication Service para extraer hashes de contraseñas de controladores de dominio, precursor crítico de ransomware |

## Herramientas y sistemas

- **Zeek (anteriormente Bro)**: Marco de análisis de red que genera registros estructurados para conexiones SMB, Kerberos, DNS, HTTP y TLS
- **Suricata**: IDS/IPS de alto rendimiento con análisis de protocolos y soporte multihilo para detección de firmas de ransomware
- **Arkime (anteriormente Moloch)**: Plataforma de captura completa de paquetes y búsqueda para investigación forense profunda de eventos de red
- **RITA (Real Intelligence Threat Analytics)**: Herramienta de código abierto para detectar balizas, túneles DNS y conexiones largas en registros de Zeek
- **AC-Hunter**: Plataforma de caza de amenazas de red de Active Countermeasures para detección de balizas e identificación de C2

## Escenarios comunes

### Escenario: Detección de precursores de LockBit en una red de manufactura

**Contexto**: El SOC de una empresa manufacturera recibe una alerta por tráfico SMB inusual desde una estación de trabajo (10.1.5.42) en el departamento de ingeniería. La estación de trabajo se conectó a 47 hosts internos en el puerto 445 en 5 minutos a las 2:00 AM.

**Enfoque**:
1. El análisis de conn.log de Zeek muestra que 10.1.5.42 inició conexiones a 47 IP internas únicas en los puertos 445, 135 y 3389 entre las 01:55 y las 02:05
2. ssl.log de Zeek revela una conexión HTTPS saliente hacia 185.x.x.x cada 60 segundos con cargas útiles consistentes de 48 bytes (patrón de baliza de Cobalt Strike)
3. El análisis de balizas de RITA confirma una puntuación alta de baliza (0.96) para la IP externa con jitter de 60 segundos
4. kerberos.log de Zeek muestra solicitudes TGS-REQ para múltiples cuentas SPN desde 10.1.5.42 (Kerberoasting)
5. Los eventos tree_connect de SMB muestran acceso a recursos compartidos ADMIN$ en 12 hosts (preparación de movimiento lateral)
6. Contención: Host aislado, credenciales del usuario de ingeniería restablecidas, regla de bloqueo desplegada para la IP de C2
7. Se inició la RI completa antes de que pudiera comenzar el despliegue del ransomware

**Errores comunes**:
- Descartar los escaneos internos de puertos como actividad de un escáner de vulnerabilidades sin verificar que el origen sea un escáner autorizado
- No correlacionar alertas individuales de baja severidad (anomalía DNS + acceso SMB + inicios de sesión fallidos) en una cadena de alta severidad
- Establecer umbrales de detección demasiado altos para evitar falsos positivos, perdiendo de vista el reconocimiento lento y discreto
- Ignorar el análisis de tráfico cifrado (huellas digitales JA3/JA4) que puede identificar Cobalt Strike incluso dentro de túneles TLS

## Formato de salida

```
## Ransomware Precursor Detection Alert

**Alert ID**: [SIEM-generated ID]
**Detection Time**: [Timestamp]
**Source Host**: [IP / Hostname]
**Confidence**: [High / Medium / Low]
**Kill Chain Phase**: [Initial Access / C2 / Credential Harvest / Recon / Lateral Movement / Staging]

### Indicators Detected
| Indicator | Source | Detail | MITRE ATT&CK |
|-----------|--------|--------|--------------|
| [Type] | [Zeek/Suricata/SIEM] | [Description] | [T-ID] |

### Correlation Chain
1. [Timestamp] - [Event 1]
2. [Timestamp] - [Event 2]
3. [Timestamp] - [Event 3]

### Recommended Actions
- [ ] Isolate source host from network
- [ ] Check EDR telemetry for host-based indicators
- [ ] Reset credentials for affected user accounts
- [ ] Block identified C2 infrastructure
- [ ] Escalate to incident response team
```