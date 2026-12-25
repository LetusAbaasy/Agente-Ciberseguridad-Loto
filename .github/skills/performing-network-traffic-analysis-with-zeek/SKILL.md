---
name: realizacion-de-analisis-de-trafico-de-red-con-zeek
description: Despliega Zeek (anteriormente Bro) como monitor pasivo de seguridad de red para generar registros estructurados de metadatos de protocolos (HTTP, DNS, TLS, SSH, SMTP, FTP y más), escribir scripts de detección personalizados e integrar las salidas con plataformas SIEM. Úsalo al establecer monitoreo continuo de tráfico de red de alta fidelidad para detección de amenazas, identificación de anomalías o investigación forense más allá de lo que ofrece el análisis de PCAP en bruto.
domain: cybersecurity
subdomain: network-security
tags:
- zeek
- monitoreo-de-red
- analisis-de-trafico
- ids
- nids
- pcap
- deteccion-de-amenazas
- forense
- integracion-siem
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
- T1685.002
---

# Realización de análisis de tráfico de red con Zeek

## Descripción general

Zeek (anteriormente Bro) es un marco de análisis de red de código abierto que opera como monitor pasivo de seguridad de red. A diferencia de los IDS tradicionales basados en firmas, Zeek genera registros estructurados de alta fidelidad a partir del tráfico de red observado, capturando metadatos detallados para protocolos como HTTP, DNS, TLS, SSH, SMTP, FTP y decenas más. El lenguaje de scripting extensible de Zeek permite implementar lógica de detección personalizada, análisis de comportamiento y respuesta automatizada. Esta habilidad cubre el despliegue de Zeek, su arquitectura de registros, la escritura de scripts de detección personalizados y la integración con plataformas SIEM.

## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren análisis de tráfico de red con Zeek
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Servidor Linux (Ubuntu 22.04+ o CentOS 8+) con 4+ núcleos de CPU y 8GB+ de RAM
- TAP de red o duplicación de puerto SPAN configurados para la captura de tráfico
- Zeek 6.0+ instalado (mediante gestor de paquetes o compilación desde fuente)
- Privilegios root o del grupo de captura para capturar paquetes
- Plataforma SIEM (Splunk, ELK Stack o QRadar) para la ingesta de registros

## Conceptos principales

### Arquitectura de Zeek

Zeek opera en dos modos principales:

1. **Captura en vivo**: Monitorea el tráfico en tiempo real en una o más interfaces de red
2. **Análisis offline**: Procesa archivos PCAP guardados para análisis retrospectivo

La canalización de procesamiento consta de:

- **Capa de captura de paquetes**: Lee paquetes sin procesar desde interfaces o archivos PCAP
- **Motor de eventos**: Reensambla flujos TCP y genera eventos de protocolo
- **Intérprete de scripts**: Ejecuta scripts de Zeek que procesan eventos y generan registros
- **Marco de registros**: Escribe registros estructurados en TSV, JSON o formatos personalizados

### Arquitectura de registros

Zeek genera archivos de registro específicos por protocolo:

| Archivo de registro | Descripción |
|---------------------|-------------|
| `conn.log` | Resúmenes de conexiones TCP/UDP/ICMP con duración, bytes y estado |
| `dns.log` | Consultas y respuestas DNS con tipo de consulta, respuestas y TTL |
| `http.log` | Solicitudes/respuestas HTTP con URI, user agents y tipos MIME |
| `ssl.log` | Detalles del handshake TLS, incluida cadena de certificados y JA3/JA3S |
| `files.log` | Transferencias de archivos con tipos MIME y hashes (MD5, SHA1, SHA256) |
| `notice.log` | Alertas generadas por scripts de detección de Zeek |
| `weird.log` | Anomalías de protocolo y comportamientos inesperados |
| `x509.log` | Detalles de certificados extraídos de conexiones TLS |
| `smtp.log` | Metadatos de correo electrónico incluyendo remitente, destinatario y asunto |
| `ssh.log` | Detalles de conexión SSH y resultados de autenticación |
| `pe.log` | Metadatos de archivos Portable Executable |
| `dpd.log` | Fallos de detección dinámica de protocolos (Dynamic Protocol Detection) |

## Flujo de trabajo

### Paso 1: Instalar y configurar Zeek

```bash
# Install Zeek on Ubuntu
sudo apt-get install -y zeek

# Or install from Zeek repository
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' | \
    sudo tee /etc/apt/sources.list.d/zeek.list
sudo apt-get update && sudo apt-get install -y zeek-lts

# Verify installation
zeek --version
```

Configura la topología de nodos en `/opt/zeek/etc/node.cfg`:

```ini
[manager]
type=manager
host=localhost

[proxy-1]
type=proxy
host=localhost

[worker-1]
type=worker
host=localhost
interface=eth0
lb_method=pf_ring
lb_procs=4

[worker-2]
type=worker
host=localhost
interface=eth1
lb_method=pf_ring
lb_procs=4
```

Configura las definiciones de red en `/opt/zeek/etc/networks.cfg`:

```
# Internal network ranges
10.0.0.0/8         Private RFC1918
172.16.0.0/12      Private RFC1918
192.168.0.0/16     Private RFC1918
```

### Paso 2: Configurar el registro y la salida

Edita `/opt/zeek/share/zeek/site/local.zeek`:

```zeek
# Load standard detection scripts
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl
@load base/protocols/ssh
@load base/protocols/smtp
@load base/protocols/ftp

# Load file analysis
@load base/files/hash-all-files
@load base/files/extract-all-files

# Load detection frameworks
@load base/frameworks/notice
@load base/frameworks/intel
@load base/frameworks/files
@load base/frameworks/software

# Load additional protocol analyzers
@load policy/protocols/ssl/validate-certs
@load policy/protocols/ssl/log-hostcerts-only
@load policy/protocols/ssh/detect-bruteforcing
@load policy/protocols/dns/detect-external-names
@load policy/protocols/http/detect-sqli

# Enable JA3 fingerprinting
@load policy/protocols/ssl/ja3

# Enable JSON output for SIEM ingestion
@load policy/tuning/json-logs

redef LogAscii::use_json = T;

# Configure file extraction directory
redef FileExtract::prefix = "/opt/zeek/extracted/";

# Set notice email
redef Notice::mail_dest = "soc@example.com";
```

### Paso 3: Escribir scripts de detección personalizados

Crea scripts de detección para amenazas comunes:

**Detectar túneles DNS** (`/opt/zeek/share/zeek/site/detect-dns-tunnel.zeek`):

```zeek
@load base/protocols/dns

module DNSTunnel;

export {
    redef enum Notice::Type += {
        DNS_Tunnel_Suspected
    };

    # Threshold for suspicious DNS query length
    const query_len_threshold = 50 &redef;

    # Track query counts per host per domain
    global dns_query_counts: table[addr, string] of count &default=0 &create_expire=5min;

    # High query volume threshold
    const query_volume_threshold = 100 &redef;
}

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
{
    if ( |query| > query_len_threshold )
    {
        local parts = split_string(query, /\./);
        if ( |parts| > 3 )
        {
            local base_domain = cat(parts[|parts|-2], ".", parts[|parts|-1]);
            dns_query_counts[c$id$orig_h, base_domain] += 1;

            if ( dns_query_counts[c$id$orig_h, base_domain] > query_volume_threshold )
            {
                NOTICE([$note=DNS_Tunnel_Suspected,
                        $msg=fmt("Possible DNS tunneling: %s queries to %s with long query names",
                                 c$id$orig_h, base_domain),
                        $conn=c,
                        $identifier=cat(c$id$orig_h, base_domain),
                        $suppress_for=30min]);
            }
        }
    }
}
```

**Detectar comportamiento de beaconing** (`/opt/zeek/share/zeek/site/detect-beaconing.zeek`):

```zeek
@load base/protocols/conn

module Beaconing;

export {
    redef enum Notice::Type += {
        C2_Beacon_Detected
    };

    # Track connection intervals
    global conn_intervals: table[addr, addr, port] of vector of time &create_expire=1hr;

    const min_connections = 20 &redef;
    const jitter_threshold = 0.15 &redef;
}

event connection_state_remove(c: connection)
{
    if ( c$id$resp_p == 80/tcp || c$id$resp_p == 443/tcp )
    {
        local key = [c$id$orig_h, c$id$resp_h, c$id$resp_p];

        if ( key !in conn_intervals )
            conn_intervals[key] = vector();

        conn_intervals[key] += network_time();

        if ( |conn_intervals[key]| >= min_connections )
        {
            local intervals: vector of interval = vector();
            local i = 1;
            while ( i < |conn_intervals[key]| )
            {
                intervals += conn_intervals[key][i] - conn_intervals[key][i-1];
                i += 1;
            }

            # Calculate mean and standard deviation
            local sum_val = 0.0;
            for ( idx in intervals )
                sum_val += interval_to_double(intervals[idx]);

            local mean_val = sum_val / |intervals|;

            local variance = 0.0;
            for ( idx in intervals )
            {
                local diff = interval_to_double(intervals[idx]) - mean_val;
                variance += diff * diff;
            }
            variance = variance / |intervals|;
            local stddev = sqrt(variance);

            if ( mean_val > 0 && (stddev / mean_val) < jitter_threshold )
            {
                NOTICE([$note=C2_Beacon_Detected,
                        $msg=fmt("Possible C2 beaconing: %s -> %s:%s (interval=%.1fs, jitter=%.2f)",
                                 c$id$orig_h, c$id$resp_h, c$id$resp_p,
                                 mean_val, stddev/mean_val),
                        $conn=c,
                        $identifier=cat(c$id$orig_h, c$id$resp_h),
                        $suppress_for=1hr]);
            }
        }
    }
}
```

### Paso 4: Configurar el marco Intel

Carga fuentes de inteligencia de amenazas en Zeek:

```zeek
# In local.zeek
@load frameworks/intel/seen
@load frameworks/intel/do_notice

redef Intel::read_files += {
    "/opt/zeek/intel/malicious-ips.intel",
    "/opt/zeek/intel/malicious-domains.intel",
    "/opt/zeek/intel/malicious-hashes.intel",
};
```

Formato de archivo Intel (`/opt/zeek/intel/malicious-ips.intel`):

```
#fields	indicator	indicator_type	meta.source	meta.desc	meta.do_notice
198.51.100.50	Intel::ADDR	abuse.ch	Known C2 server	T
203.0.113.100	Intel::ADDR	threatfeed	Ransomware infrastructure	T
```

### Paso 5: Desplegar y operar

```bash
# Deploy Zeek cluster
sudo /opt/zeek/bin/zeekctl deploy

# Check cluster status
sudo /opt/zeek/bin/zeekctl status

# Process offline PCAP
zeek -r capture.pcap local.zeek

# View logs
cat /opt/zeek/logs/current/conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto service duration orig_bytes resp_bytes

# Search for specific connections
cat /opt/zeek/logs/current/dns.log | zeek-cut query answers | grep -i "suspicious"

# Rotate logs
sudo /opt/zeek/bin/zeekctl cron
```

### Paso 6: Integración con SIEM

**Configuración de Filebeat para ELK Stack:**

```yaml
filebeat.inputs:
  - type: log
    enabled: true
    paths:
      - /opt/zeek/logs/current/*.log
    json.keys_under_root: true
    json.add_error_key: true
    fields:
      source: zeek
    fields_under_root: true

output.elasticsearch:
  hosts: ["https://elasticsearch:9200"]
  index: "zeek-%{+yyyy.MM.dd}"

setup.template.name: "zeek"
setup.template.pattern: "zeek-*"
```

## Técnicas de análisis

### Análisis de conexiones

```bash
# Find top talkers by bytes
cat conn.log | zeek-cut id.orig_h orig_bytes | sort -t$'\t' -k2 -rn | head -20

# Find long-duration connections (potential C2)
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p duration | awk '$4 > 3600' | sort -t$'\t' -k4 -rn

# Find connections with unusual ports
cat conn.log | zeek-cut id.resp_p proto | sort | uniq -c | sort -rn | head -30
```

### Análisis de TLS

```bash
# Find self-signed certificates
cat ssl.log | zeek-cut server_name validation_status | grep "self signed"

# Extract JA3 fingerprints for known malware
cat ssl.log | zeek-cut ja3 server_name | sort | uniq -c | sort -rn

# Find expired certificates
cat ssl.log | zeek-cut server_name not_valid_after | awk -F'\t' '$2 < systime()'
```

## Mejores prácticas

- **TAP sobre SPAN**: Usar TAP de red en lugar de puertos SPAN para evitar pérdida de paquetes bajo carga
- **Escalamiento de workers**: Asignar 1 worker de Zeek por cada 1 Gbps de tráfico monitoreado
- **Clústeres AF_PACKET**: Usar AF_PACKET con balanceo de carga para procesamiento multinúcleo
- **Rotación de registros**: Configurar rotación y archivado automático de logs (por defecto: cada hora)
- **Actualizaciones de inteligencia**: Automatizar la actualización de fuentes de inteligencia de amenazas al menos una vez al día
- **Monitoreo de pérdida de paquetes**: Monitorear `capture_loss.log` para detectar paquetes descartados
- **Scripts personalizados**: Desarrollar detecciones específicas para la organización según el panorama de amenazas

## Referencias

- [Zeek Documentation](https://docs.zeek.org/en/master/)
- [Zeek Scripting Reference](https://docs.zeek.org/en/master/script-reference/index.html)
- [Zeek Intel Framework](https://docs.zeek.org/en/master/frameworks/intel.html)
- [CISA Zeek Resources](https://www.cisa.gov/resources-tools/services/kismet)
- [Zeek GitHub Repository](https://github.com/zeek/zeek)