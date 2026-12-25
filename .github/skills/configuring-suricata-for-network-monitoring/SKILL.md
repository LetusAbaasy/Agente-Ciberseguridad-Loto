---
name: configurando-suricata-para-monitoreo-de-redes
description: 'Despliega y configura Suricata IDS/IPS con conjuntos de reglas de Emerging Threats,
  registro en formato EVE JSON, y reglas personalizadas para inspección de tráfico de alto rendimiento,
  consciente de protocolos (HTTP, TLS, DNS, SMB) e integración con SIEM. Use cuando ejecute Suricata
  en modo IDS o IPS inline para detectar o bloquear tráfico malicioso, o al combinar detección basada en firmas
  y detección de anomalías de protocolos con extracción de archivos.

  '
domain: ciberseguridad
subdomain: seguridad-de-redes
tags:
- seguridad-de-redes
- suricata
- ids
- ips
- monitoreo-de-redes
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1046
- T1071.001
- T1572
- T1048
- T1573.001
---
# Configuración de Suricata para Monitoreo de Redes

## Cuándo Usar

- Despliegue de un IDS/IPS de alto rendimiento capaz de procesamiento multihilo de paquetes para enlaces de red de 10+ Gbps
- Monitoreo del tráfico de red con inspección consciente de protocolos para HTTP, TLS, DNS, SMB y otros protocolos
- Generación de registros estructurados EVE JSON para ingestión directa en SIEM sin necesidad de parsers personalizados
- Ejecución en modo inline (IPS) para bloquear activamente tráfico malicioso en puntos críticos de red
- Combinación de detección basada en firmas con detección de anomalías de protocolos y extracción de archivos

**No usar** como solución de seguridad independiente sin controles complementarios, para inspección de tráfico cifrado sin capacidades de descifrado TLS, o en sistemas con CPU/memoria insuficientes para el volumen esperado de tráfico.

## Requisitos Previos

- Suricata 7.0+ instalado desde PPA o fuente (`suricata --build-info`)
- Interfaz de red en un puerto span, tap o puente inline para captura de tráfico
- Soporte AF_PACKET o DPDK para captura de paquetes de alto rendimiento
- Suscripción al conjunto de reglas Emerging Threats Open o Pro (o reglas Snort Talos mediante oinkcode)
- Herramienta suricata-update para gestión automatizada de reglas
- Elasticsearch/Kibana o Splunk para análisis y visualización de logs

## Flujo de Trabajo

### Paso 1: Instalar Suricata y Dependencias

```bash
# Install from PPA (Ubuntu/Debian)
sudo add-apt-repository ppa:oisf/suricata-stable
sudo apt update
sudo apt install -y suricata suricata-update jq

# Verify installation
suricata --build-info | grep -E "Version|AF_PACKET|NFQueue"

# Or install from source for latest features
sudo apt install -y libpcre2-dev build-essential autoconf automake libtool \
  libpcap-dev libnet1-dev libyaml-dev libjansson-dev libcap-ng-dev \
  libmagic-dev libnetfilter-queue-dev libhiredis-dev rustc cargo cbindgen
git clone https://github.com/OISF/suricata.git
cd suricata && git clone https://github.com/OISF/libhtp.git -b 0.5.x
./autogen.sh && ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
  --enable-nfqueue --enable-af-packet
make -j$(nproc) && sudo make install install-conf
```

### Paso 2: Configurar Interfaces de Red

```bash
# Disable NIC offloading features
sudo ethtool -K eth1 gro off lro off tso off gso off rx off tx off sg off

# Set interface to promiscuous mode
sudo ip link set eth1 promisc on

# For high-performance deployments, configure AF_PACKET with multiple threads
# Edit /etc/suricata/suricata.yaml
```

### Paso 3: Configurar suricata.yaml

```yaml
# /etc/suricata/suricata.yaml (key sections)

# Network variables
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"

# Default rule path
default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules

# AF_PACKET configuration for high performance
af-packet:
  - interface: eth1
    threads: auto
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    ring-size: 200000
    buffer-size: 262144

# EVE JSON logging (primary output format)
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      pcap-file: false
      community-id: true
      types:
        - alert:
            tagged-packets: yes
            payload: yes
            payload-printable: yes
            http-body: yes
            http-body-printable: yes
        - http:
            extended: yes
        - dns:
            query: yes
            answer: yes
        - tls:
            extended: yes
        - files:
            force-magic: yes
            force-hash: [md5, sha256]
        - smtp:
            extended: yes
        - flow
        - netflow
        - anomaly:
            enabled: yes
        - stats:
            totals: yes
            threads: yes

  # PCAP logging for captured packets that trigger alerts
  - pcap-log:
      enabled: yes
      filename: alert-%n.pcap
      limit: 100mb
      max-files: 50
      mode: normal
      use-stream-depth: no
      honor-pass-rules: no

# Stream engine settings
stream:
  memcap: 512mb
  checksum-validation: no
  reassembly:
    memcap: 1gb
    depth: 1mb
    toserver-chunk-size: 2560
    toclient-chunk-size: 2560

# Detection engine
detect:
  profile: high
  custom-values:
    toclient-groups: 200
    toserver-groups: 200
  sgh-mpm-context: auto
  inspection-recursion-limit: 3000

# Protocol detection and parsing
app-layer:
  protocols:
    http:
      enabled: yes
      memcap: 64mb
    tls:
      enabled: yes
      detection-ports:
        dp: 443, 8443
      ja3-fingerprints: yes
    dns:
      enabled: yes
      tcp:
        enabled: yes
      udp:
        enabled: yes
    smb:
      enabled: yes
      detection-ports:
        dp: 139, 445
    ssh:
      enabled: yes
      hassh: yes
```

### Paso 4: Descargar y Gestionar Conjuntos de Reglas

```bash
# Update Suricata rules using suricata-update
sudo suricata-update

# Enable additional rule sources
sudo suricata-update list-sources
sudo suricata-update enable-source et/open
sudo suricata-update enable-source oisf/trafficid
sudo suricata-update enable-source ptresearch/attackdetection

# Update with all enabled sources
sudo suricata-update

# Check rule statistics
sudo suricata-update list-sources --enabled
wc -l /var/lib/suricata/rules/suricata.rules

# Disable noisy rules
sudo tee /etc/suricata/disable.conf << 'EOF'
# Disable overly broad rules
2100498
2013028
2210000-2210050
group:emerging-policy.rules
EOF

# Create custom local rules
sudo tee /etc/suricata/rules/local.rules << 'EOF'
# Detect reverse shell connections
alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (msg:"LOCAL Reverse Shell Port 4444"; flow:established,to_server; content:"|2f 62 69 6e 2f|"; sid:9000001; rev:1; classtype:trojan-activity; priority:1;)

# Detect DNS tunneling by query length
alert dns $HOME_NET any -> any any (msg:"LOCAL DNS Tunneling Long Query"; dns.query; content:"."; offset:50; sid:9000002; rev:1; classtype:policy-violation; priority:2;)

# Detect TLS to suspicious JA3 hash (Cobalt Strike default)
alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"LOCAL Cobalt Strike JA3 Hash"; ja3.hash; content:"72a589da586844d7f0818ce684948eea"; sid:9000003; rev:1; classtype:trojan-activity; priority:1;)

# Detect SSH brute force
alert ssh $EXTERNAL_NET any -> $HOME_NET 22 (msg:"LOCAL SSH Brute Force Attempt"; flow:to_server; threshold:type both, track by_src, count 10, seconds 60; sid:9000004; rev:1; classtype:attempted-admin; priority:2;)

# Detect data exfiltration via HTTP POST (large uploads)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LOCAL Large HTTP POST Upload"; flow:to_server,established; http.method; content:"POST"; http.content_len; content:">"; byte_test:8,>,10000000,0,string; sid:9000005; rev:1; classtype:policy-violation; priority:2;)
EOF

# Add local rules to configuration
echo "  - local.rules" | sudo tee -a /etc/suricata/suricata.yaml
```

### Paso 5: Desplegar y Validar

```bash
# Validate configuration
sudo suricata -T -c /etc/suricata/suricata.yaml -v

# Run Suricata in IDS mode
sudo suricata -c /etc/suricata/suricata.yaml --af-packet=eth1 -D

# Or run in IPS mode (inline with NFQueue)
# First configure iptables to send traffic to NFQueue
# sudo iptables -I FORWARD -j NFQUEUE --queue-num 0
# sudo suricata -c /etc/suricata/suricata.yaml -q 0 -D

# Create systemd service
sudo tee /etc/systemd/system/suricata.service << 'EOF'
[Unit]
Description=Suricata IDS/IPS
After=network.target
Requires=network.target

[Service]
Type=simple
ExecStartPre=/usr/bin/suricata -T -c /etc/suricata/suricata.yaml
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --af-packet=eth1 --pidfile /var/run/suricata.pid
ExecReload=/bin/kill -USR2 $MAINPID
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl enable --now suricata

# Test with a known signature
curl http://testmynids.org/uid/index.html
# Should trigger ET GPL rule for uid.

# Verify alerts are generated
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert")'
```

### Paso 6: Integrar con SIEM y Monitorear

```bash
# Parse EVE JSON with jq for quick analysis
# Top 10 alerts
cat /var/log/suricata/eve.json | jq -r 'select(.event_type=="alert") | .alert.signature' | sort | uniq -c | sort -rn | head -10

# Extract IOCs from alerts
cat /var/log/suricata/eve.json | jq -r 'select(.event_type=="alert") | [.timestamp, .src_ip, .dest_ip, .alert.signature, .alert.severity] | @csv' > alert_summary.csv

# JA3 fingerprint analysis
cat /var/log/suricata/eve.json | jq -r 'select(.event_type=="tls") | [.src_ip, .tls.ja3.hash, .tls.sni] | @csv' | sort | uniq -c | sort -rn

# DNS query analysis
cat /var/log/suricata/eve.json | jq -r 'select(.event_type=="dns" and .dns.type=="query") | [.src_ip, .dns.rrname, .dns.rrtype] | @csv' | sort | uniq -c | sort -rn | head -20

# Configure Filebeat for Elastic integration
sudo tee /etc/filebeat/modules.d/suricata.yml << 'EOF'
- module: suricata
  eve:
    enabled: true
    var.paths: ["/var/log/suricata/eve.json"]
EOF

sudo filebeat modules enable suricata
sudo systemctl restart filebeat

# Monitor Suricata performance
cat /var/log/suricata/eve.json | jq 'select(.event_type=="stats") | .stats.capture' | tail -1
# Check for packet drops: kernel_drops should be 0
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **EVE JSON** | Formato de registro principal de Suricata que produce eventos estructurados en formato JSON para alertas, metadatos de protocolo, registros de flujo y estadísticas |
| **AF_PACKET** | Mecanismo de captura de paquetes del kernel Linux utilizado por Suricata para captura de tráfico de alto rendimiento con capacidades de bypass del kernel |
| **JA3/JA3S** | Método de huella digital TLS que genera valores hash a partir de parámetros del Client Hello y Server Hello para identificar aplicaciones y malware |
| **HASSH** | Método de huella digital SSH similar al JA3 que crea hashes a partir de parámetros de intercambio de claves SSH para identificar implementaciones de cliente y servidor SSH |
| **Community ID** | Hash estandarizado de identificador de flujo que permite correlacionar el mismo flujo de red entre diferentes herramientas de monitoreo (Suricata, Zeek, Wireshark) |
| **suricata-update** | Herramienta oficial de gestión de reglas que descarga, fusiona y gestiona múltiples conjuntos de reglas con controles de habilitación/deshabilitación |

## Herramientas y Sistemas

- **Suricata 7.0+**: Motor abierto multihilo de IDS/IPS/NSM con detección de protocolos, extracción de archivos y huella digital JA3/HASSH
- **suricata-update**: Herramienta de gestión de conjuntos de reglas que soporta ET Open, ET Pro, reglas Snort y fuentes de reglas personalizadas
- **Stack Elástico (ELK)**: Plataforma de agregación y visualización de logs con módulo nativo para Suricata en Filebeat para dashboards y alertas
- **Scirius**: Interfaz web para gestión de reglas de Suricata, edición, habilitación/deshabilitación y monitoreo del rendimiento de reglas
- **Evebox**: Visualizador ligero de eventos EVE JSON de Suricata con gestión de alertas y capacidades de escalado

## Escenarios Comunes

### Escenario: Despliegue de IDS Suricata en Perímetro de Red Empresarial de 10 Gbps

**Contexto**: Una empresa tecnológica necesita desplegar un IDS en su punto de egreso a internet, manejando 10 Gbps de tráfico. Requieren registro de metadatos de nivel de protocolo para caza de amenazas, alertas basadas en firmas para amenazas conocidas y huella digital JA3 para detectar comunicaciones C2 de malware. Las alertas deben alimentarse a su SIEM Elástico.

**Enfoque**:
1. Desplegar Suricata en un servidor con 16 núcleos de CPU, 64 GB de RAM y dos NICs de 10G usando AF_PACKET con 14 hilos de trabajo
2. Habilitar los conjuntos de reglas ET Open y ptresearch/attackdetection mediante suricata-update, totalizando aproximadamente 35,000 reglas activas
3. Configurar registro EVE JSON con community-id, metadatos extendidos HTTP/TLS/DNS y hashing de archivos (MD5 + SHA256)
4. Habilitar huella digital JA3 y HASSH para perfilado de tráfico TLS y SSH
5. Escribir reglas personalizadas para amenazas específicas de la organización: hashes JA3 conocidos como maliciosos, consultas DNS a dominios DGA, subidas masivas de datos a destinos inusuales
6. Integrar con Elastic mediante el módulo Suricata de Filebeat, desplegando dashboards preconstruidos en Kibana para visibilidad en tiempo real
7. Ajustar reglas durante un período de base de 2 semanas, deshabilitando generadores de falsos positivos y ajustando umbrales

**Errores Comunes**:
- No asignar suficientes hilos de CPU, causando pérdidas de paquetes en volúmenes máximos de tráfico
- Habilitar todas las reglas disponibles sin ajuste, sobrecargando a los analistas con falsos positivos
- Olvidar deshabilitar el offloading de NIC, resultando en checksums incorrectos y detecciones perdidas
- No habilitar community-id, dificultando la correlación de eventos Suricata con herramientas como Zeek u otras