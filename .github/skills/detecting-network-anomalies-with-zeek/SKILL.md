---
name: detección-de-anomalías-de-red-con-zeek
description: Despliega y configura Zeek (anteriormente Bro) para analizar pasivamente el tráfico de red, generar registros estructurados de conexión/DNS/HTTP/SSL/archivos, detectar comportamiento anómalo y escribir scripts personalizados para amenazas específicas de la organización. Úsalo para monitoreo pasivo en puntos de estrangulamiento de red, alimentar al SIEM/caza de amenazas con metadatos de protocolo o análisis retrospectivo de logs durante respuesta a incidentes; no sustituye a un IDS/IPS en línea ni a agentes de host.
domain: ciberseguridad
subdomain: seguridad-de-red
tags:
- seguridad-de-red
- zeek
- monitoreo-de-red
- detección-de-anomalías
- caza-de-amenazas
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
---
# Detección de Anomalías de Red con Zeek

## Cuándo Usar

- Desplegar monitoreo pasivo de seguridad de red en puntos clave de estrangulamiento para visibilidad continua
- Generar registros estructurados de conexión, DNS, HTTP, SSL y transferencia de archivos para ingestión en SIEM y caza de amenazas
- Escribir scripts personalizados de Zeek para detectar amenazas específicas de la organización, violaciones de políticas o comportamiento de beaconing
- Realizar análisis retrospectivo sobre metadatos de red para investigar incidentes de seguridad
- Complementar soluciones IDS con análisis de metadatos a nivel de protocolo que las herramientas basadas en firmas pueden pasar por alto

**No usar** como reemplazo de un IDS/IPS en línea que pueda bloquear tráfico activamente, para monitorear cargas útiles cifradas sin inspección TLS ni en endpoints donde los agentes basados en host son más apropiados.

## Requisitos Previos

- Zeek 6.0+ instalado desde el código fuente o gestor de paquetes (`zeek --version`)
- Interfaz de red configurada en un puerto SPAN, TAP de red o espejo de switch virtual para captura pasiva
- Suficiente almacenamiento en disco para los archivos de registro (estimar 1-5 GB/día por cada 100 Mbps de tráfico monitoreado)
- Familiaridad con el lenguaje de scripting de Zeek para escribir detecciones personalizadas
- Sistema de agregación de registros (Splunk, Elastic, Graylog) para análisis centralizado

## Flujo de Trabajo

### Paso 1: Instalar y Configurar Zeek

```bash
# Install Zeek on Ubuntu/Debian
sudo apt install -y zeek

# Or install from source for latest version
git clone --recursive https://github.com/zeek/zeek
cd zeek && ./configure --prefix=/opt/zeek && make -j$(nproc) && sudo make install
export PATH=/opt/zeek/bin:$PATH

# Configure the monitoring interface
sudo vi /opt/zeek/etc/node.cfg
```

```ini
# /opt/zeek/etc/node.cfg
[zeek]
type=standalone
host=localhost
interface=eth1
```

```bash
# Configure local network definitions
sudo vi /opt/zeek/etc/networks.cfg
```

```
# /opt/zeek/etc/networks.cfg
10.0.0.0/8       Internal
172.16.0.0/12    Internal
192.168.0.0/16   Internal
```

```bash
# Disable NIC offloading for accurate packet capture
sudo ethtool -K eth1 rx off tx off gro off lro off tso off gso off

# Deploy Zeek
sudo zeekctl deploy

# Verify Zeek is running
sudo zeekctl status
```

### Paso 2: Comprender y Navegar los Registros de Zeek

```bash
# Zeek generates structured log files in /opt/zeek/logs/current/
ls /opt/zeek/logs/current/

# Key log files:
# conn.log       - All network connections (TCP, UDP, ICMP)
# dns.log        - DNS queries and responses
# http.log       - HTTP requests and responses
# ssl.log        - SSL/TLS handshake details
# files.log      - File transfers observed on the network
# notice.log     - Alerts from Zeek detection scripts
# weird.log      - Protocol anomalies and errors
# x509.log       - X.509 certificate details
# smtp.log       - SMTP email transactions
# ssh.log        - SSH connection details

# View connection log with zeek-cut for column selection
cat /opt/zeek/logs/current/conn.log | zeek-cut ts id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes

# View DNS log
cat /opt/zeek/logs/current/dns.log | zeek-cut ts id.orig_h query qtype_name answers

# View HTTP log
cat /opt/zeek/logs/current/http.log | zeek-cut ts id.orig_h host uri method status_code user_agent
```

### Paso 3: Escribir Scripts de Detección Personalizados

```bash
# Create a custom detection script directory
sudo mkdir -p /opt/zeek/share/zeek/site/custom-detections
```

Crea un script para detectar tunelización DNS:

```zeek
# /opt/zeek/share/zeek/site/custom-detections/dns-tunneling.zeek
@load base/frameworks/notice

module DNSTunneling;

export {
    redef enum Notice::Type += {
        DNS_Tunneling_Detected,
        DNS_Long_Query
    };

    # Threshold: number of unique queries per source in time window
    const query_threshold: count = 200 &redef;
    const time_window: interval = 5min &redef;
    const max_query_length: count = 50 &redef;
}

# Track query counts per source IP
global dns_query_counts: table[addr] of count &create_expire=5min &default=0;

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
{
    local src = c$id$orig_h;

    # Check for unusually long domain queries (base64-encoded data)
    if ( |query| > max_query_length )
    {
        NOTICE([
            $note=DNS_Long_Query,
            $msg=fmt("Unusually long DNS query from %s: %s (%d chars)", src, query, |query|),
            $src=src,
            $identifier=cat(src, query)
        ]);
    }

    # Track query volume per source
    dns_query_counts[src] += 1;

    if ( dns_query_counts[src] == query_threshold )
    {
        NOTICE([
            $note=DNS_Tunneling_Detected,
            $msg=fmt("Possible DNS tunneling: %s sent %d queries in %s", src, query_threshold, time_window),
            $src=src,
            $identifier=cat(src)
        ]);
    }
}
```

Crea un script para detectar beaconing:

```zeek
# /opt/zeek/share/zeek/site/custom-detections/beacon-detection.zeek
@load base/frameworks/notice
@load base/frameworks/sumstats

module BeaconDetection;

export {
    redef enum Notice::Type += {
        Possible_Beaconing
    };

    const beacon_threshold: count = 50 &redef;
    const observation_window: interval = 1hr &redef;
}

event zeek_init()
{
    local r1 = SumStats::Reducer(
        $stream="beacon.connections",
        $apply=set(SumStats::SUM)
    );

    SumStats::create([
        $name="detect-beaconing",
        $epoch=observation_window,
        $reducers=set(r1),
        $threshold_val(key: SumStats::Key, result: SumStats::Result) = {
            return result["beacon.connections"]$sum;
        },
        $threshold=beacon_threshold + 0.0,
        $threshold_crossed(key: SumStats::Key, result: SumStats::Result) = {
            NOTICE([
                $note=Possible_Beaconing,
                $msg=fmt("Possible beaconing: %s made %d connections in %s",
                         key$str, result["beacon.connections"]$sum, observation_window),
                $identifier=key$str
            ]);
        }
    ]);
}

event connection_state_remove(c: connection)
{
    if ( c$id$resp_h !in Site::local_nets )
    {
        local key = fmt("%s->%s:%d", c$id$orig_h, c$id$resp_h, c$id$resp_p);
        SumStats::observe("beacon.connections", [$str=key], [$num=1]);
    }
}
```

### Paso 4: Cargar Scripts Personalizados y Desplegar

```bash
# Add custom scripts to local.zeek
sudo tee -a /opt/zeek/share/zeek/site/local.zeek << 'EOF'

# Custom detection scripts
@load custom-detections/dns-tunneling.zeek
@load custom-detections/beacon-detection.zeek

# Enable additional protocol analyzers
@load protocols/ftp/software
@load protocols/http/software
@load protocols/smtp/software
@load protocols/ssh/detect-bruteforcing
@load protocols/ssl/validate-certs
@load protocols/ssl/log-hostcerts-only
@load protocols/dns/detect-external-names

# Enable file extraction
@load frameworks/files/extract-all-files

# Enable Intel framework for threat intelligence
@load frameworks/intel/seen
@load frameworks/intel/do_notice
EOF

# Reload Zeek configuration
sudo zeekctl deploy

# Verify scripts loaded without errors
sudo zeekctl diag
```

### Paso 5: Consultas de Caza de Amenazas en Registros de Zeek

```bash
# Find long-duration connections (possible C2)
cat /opt/zeek/logs/current/conn.log | zeek-cut ts id.orig_h id.resp_h id.resp_p duration | \
  awk '$5 > 3600 {print $0}' | sort -t$'\t' -k5 -rn | head -20

# Find connections with high data transfer volumes
cat /opt/zeek/logs/current/conn.log | zeek-cut ts id.orig_h id.resp_h orig_bytes resp_bytes | \
  awk '$4 > 100000000 || $5 > 100000000 {print $0}'

# Identify rare user agents (potential malware)
cat /opt/zeek/logs/current/http.log | zeek-cut user_agent | sort | uniq -c | sort -n | head -20

# Find self-signed or expired certificates
cat /opt/zeek/logs/current/ssl.log | zeek-cut ts id.orig_h id.resp_h server_name validation_status | \
  grep -v "ok"

# Detect DNS queries to newly registered domains (DGA patterns)
cat /opt/zeek/logs/current/dns.log | zeek-cut ts id.orig_h query | \
  awk -F'\t' '{n=split($3,a,"."); if(length(a[n-1]) > 10) print $0}'

# Find SSH brute force attempts
cat /opt/zeek/logs/current/ssh.log | zeek-cut ts id.orig_h id.resp_h auth_success | \
  grep "F" | awk '{print $2}' | sort | uniq -c | sort -rn | head -10

# Identify unusual port usage
cat /opt/zeek/logs/current/conn.log | zeek-cut id.resp_p proto service | \
  sort | uniq -c | sort -rn | head -50
```

### Paso 6: Integrar con SIEM y Configurar Alertas

```bash
# Configure JSON log output for SIEM ingestion
sudo tee /opt/zeek/share/zeek/site/json-logs.zeek << 'EOF'
@load policy/tuning/json-logs.zeek
redef LogAscii::use_json = T;
EOF

# Forward logs to Elastic via Filebeat
# /etc/filebeat/filebeat.yml
sudo tee /etc/filebeat/filebeat.yml << 'EOF'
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
  hosts: ["https://elastic-siem:9200"]
  index: "zeek-%{+yyyy.MM.dd}"
  username: "elastic"
  password: "${ES_PASSWORD}"
EOF

sudo systemctl enable --now filebeat

# Set up log rotation
sudo tee /etc/cron.d/zeek-logrotate << 'EOF'
0 0 * * * root /opt/zeek/bin/zeekctl cron
EOF

# Monitor Zeek health
sudo zeekctl status
sudo zeekctl netstats
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Network Security Monitor** | Herramienta de análisis pasivo que observa el tráfico de red y genera registros estructurados de metadatos sin alterar ni bloquear el flujo de tráfico |
| **Zeek Script** | Scripts orientados a eventos escritos en el lenguaje específico de dominio de Zeek que procesan eventos de red y generan avisos, registros y métricas |
| **Connection Log (conn.log)** | Registro principal de Zeek que documenta cada conexión observada con IPs de origen/destino, puertos, protocolo, duración y conteo de bytes |
| **Notice Framework** | Subsistema de Zeek para generar alertas cuando los scripts de detección identifican actividad sospechosa, escribiendo la salida en notice.log |
| **SumStats Framework** | Marco de análisis estadístico en Zeek para rastrear métricas durante ventanas de tiempo, habilitando detección de anomalías basada en umbrales |
| **Intel Framework** | Módulo de Zeek para coincidir indicadores de red observados contra fuentes de inteligencia de amenazas y generar alertas ante coincidencias |

## Herramientas y Sistemas

- **Zeek 6.0+**: Monitor de seguridad de red de código abierto que genera registros exhaustivos a nivel de protocolo mediante análisis pasivo de tráfico
- **zeek-cut**: Utilidad de Zeek para extraer columnas específicas de archivos de registro separados por tabulaciones para análisis rápido
- **zeekctl**: Herramienta de gestión de Zeek para desplegar, monitorear y administrar instancias de Zeek en implementaciones individuales o en clúster
- **RITA (Real Intelligence Threat Analytics)**: Herramienta de código abierto que analiza registros de Zeek para detectar beaconing, tunelización DNS y otros indicadores de amenaza
- **Filebeat**: Agente de Elastic para enviar registros JSON de Zeek a Elasticsearch para análisis y visualización centralizados

## Escenarios Comunes

### Escenario: Detección de Beaconing de Comando y Control en Tráfico Empresarial

**Contexto**: Un informe de inteligencia de amenazas indica que un actor de amenazas específico utiliza beaconing HTTPS con intervalos de 60 segundos hacia hosts comprometidos. El equipo del SOC necesita analizar los registros de Zeek para identificar cualquier host que presente este patrón en la red empresarial que transporta 2 Gbps de tráfico.

**Enfoque**:
1. Desplegar Zeek en un TAP de red en el punto de salida a Internet con AF_PACKET para captura de alto rendimiento
2. Habilitar el script personalizado de detección de beaconing con umbrales ajustados para intervalos de 60 segundos durante ventanas de observación de 1 hora
3. Consultar `conn.log` para conexiones a IPs externas con duración y temporización entre conexiones consistentes: filtrar conexiones donde la desviación estándar de los tiempos entre llegadas sea menor a 5 segundos
4. Cruzar las IPs de destino sospechosas con fuentes de inteligencia de amenazas cargadas en el marco Intel de Zeek
5. Examinar `ssl.log` para los certificados TLS asociados: verificar certificados autofirmados, nombres de emisores inusuales o certificados con períodos de validez cortos
6. Generar un aviso (`notice`) para cada fuente de beaconing identificada y enviarlo al SIEM para clasificación en el SOC

**Errores Frecuentes**:
- No ajustar los umbrales de detección de beaconing para el entorno, lo que genera falsos positivos de servicios legítimos de actualización (Windows Update, actualizaciones de antivirus)
- No excluir rangos de IP de CDNs y proveedores de nube que naturalmente reciben muchas conexiones repetidas
- Ejecutar Zeek sin suficientes núcleos de CPU, lo que provoca pérdida de paquetes en enlaces de alto rendimiento
- No habilitar la salida de registros en formato JSON, haciendo que la integración con el SIEM sea innecesariamente compleja con analizadores personalizados

## Formato de Salida

```
## Zeek Network Anomaly Detection Report

**Sensor**: zeek-sensor-01 (10.10.1.250)
**Monitoring Interface**: eth1 (span port from Core-SW1)
**Analysis Period**: 2024-03-15 00:00 to 2024-03-16 00:00 UTC
**Total Connections Logged**: 2,847,392

### Anomalies Detected

| Notice Type | Source | Destination | Details |
|-------------|--------|-------------|---------|
| DNS_Tunneling_Detected | 10.10.3.45 | 8.8.8.8 | 847 queries to suspect-domain.xyz in 5 min |
| Possible_Beaconing | 10.10.5.12 | 203.0.113.50:443 | 62 connections with 59.8s avg interval |
| SSL::Invalid_Server_Cert | 10.10.8.22 | 198.51.100.33:443 | Self-signed cert, CN=localhost |
| SSH::Password_Guessing | 45.33.32.156 | 10.10.20.11:22 | 487 failed attempts in 30 min |

### Recommendations
1. Isolate 10.10.3.45 and investigate for DNS tunneling malware
2. Block 203.0.113.50 at firewall and forensically image 10.10.5.12
3. Investigate self-signed TLS certificate on 198.51.100.33
4. Block 45.33.32.156 and enforce SSH key-only authentication
```
