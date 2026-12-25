---
name: configurando-snort-ids-para-deteccion-de-intrusion
description: 'Instala, configura y ajusta Snort 3 para monitorear el tráfico de red en busca de actividad maliciosa utilizando conjuntos de reglas personalizadas y comunitarias, preprocesadores y plugins de salida de alertas. Use cuando se implemente un sistema de detección de intrusiones basado en red en puntos clave de la infraestructura, escriba reglas personalizadas para Snort, ajuste conjuntos de reglas para reducir falsos positivos o integre las alertas de Snort con una plataforma SIEM.

'
domain: ciberseguridad
subdomain: seguridad-de-red
tags:
- seguridad-de-red
- snort
- ids
- deteccion-de-intrusion
- escritura-de-reglas
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1046
- T1071.001
- T1572
- T1210
- T1048
---
# Configuración de Snort IDS para Detección de Intrusiones

## Cuándo Usar

- Implementando un sistema de detección de intrusiones basado en red para monitorear el tráfico en puntos clave de la infraestructura de red
- Escribiendo reglas personalizadas para Snort para detectar amenazas específicas del entorno, patrones de ataque o violaciones de políticas
- Ajustando conjuntos de reglas existentes para reducir falsos positivos mientras se mantiene la cobertura de detección
- Integrando alertas de Snort con plataformas SIEM para monitoreo centralizado de seguridad
- Validando controles de seguridad de red generando tráfico de prueba y confirmando su detección

**No usar** como reemplazo del control de detección en endpoints, para monitorear tráfico cifrado sin inspección TLS o como único control de seguridad sin defensas complementarias.

## Requisitos Previos

- Snort 3.x instalado desde fuente o gestor de paquetes (`snort --version` para verificar)
- Interfaz de red configurada en modo promiscuo sobre un puerto span o tap de red
- DAQ (Biblioteca de Adquisición de Datos) instalado para integración con captura de paquetes
- Cuenta registrada en Snort para descargar reglas Snort Subscriber (pagas) o conjuntos comunitarios desde snort.org
- Herramienta de gestión de reglas como PulledPork 3 para actualizaciones automáticas de conjuntos de reglas
- Recursos suficientes de CPU y memoria para inspección en línea del tráfico a velocidad lineal

## Flujo de Trabajo

### Paso 1: Instalar y Verificar Snort 3

```bash
# Install dependencies (Ubuntu/Debian)
sudo apt install -y build-essential libpcap-dev libpcre3-dev libnet1-dev \
  zlib1g-dev luajit hwloc libdumbnet-dev bison flex libcmocka-dev \
  libnetfilter-queue-dev libmnl-dev autotools-dev libluajit-5.1-dev \
  pkg-config cmake libhwloc-dev liblzma-dev openssl libssl-dev cpputest \
  libsqlite3-dev uuid-dev

# Install DAQ from source
git clone https://github.com/snort3/libdaq.git
cd libdaq && ./bootstrap && ./configure && make && sudo make install

# Install Snort 3
git clone https://github.com/snort3/snort3.git
cd snort3 && ./configure_cmake.sh --prefix=/usr/local
cd build && make -j$(nproc) && sudo make install
sudo ldconfig

# Verify installation
snort -V
```

### Paso 2: Configurar Interfaces de Red

```bash
# Disable offloading features that interfere with packet inspection
sudo ethtool -K eth1 gro off lro off tso off gso off rx off tx off

# Enable promiscuous mode
sudo ip link set eth1 promisc on

# Create systemd service for persistent interface configuration
sudo tee /etc/systemd/system/snort-iface.service << 'EOF'
[Unit]
Description=Configure Snort capture interface
Before=snort.service

[Service]
Type=oneshot
ExecStart=/sbin/ethtool -K eth1 gro off lro off tso off gso off rx off tx off
ExecStart=/sbin/ip link set eth1 promisc on
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl enable snort-iface.service
```

### Paso 3: Configurar Snort 3 con Configuración en Lua

```bash
# Create Snort directory structure
sudo mkdir -p /usr/local/etc/snort/{rules,builtin_rules,lists,appid}
sudo mkdir -p /var/log/snort

# Edit the main Snort configuration
sudo tee /usr/local/etc/snort/snort.lua << 'LUAEOF'
-- Snort 3 Configuration

-- Network variables
HOME_NET = '10.10.0.0/16'
EXTERNAL_NET = '!$HOME_NET'

-- Path variables
RULE_PATH = '/usr/local/etc/snort/rules'
BUILTIN_RULE_PATH = '/usr/local/etc/snort/builtin_rules'

-- Configure DAQ
daq = {
    module_dirs = { '/usr/local/lib/daq' },
    modules = { { name = 'afpacket', variables = { 'buffer_size_mb=256' } } }
}

-- Decoder configuration
normalizer = { tcp = { ips = true } }

-- Stream inspection
stream = { }
stream_tcp = { policy = 'linux', session_timeout = 180 }
stream_udp = { session_timeout = 30 }
stream_icmp = { }

-- HTTP inspection
http_inspect = { }

-- DNS inspection
dns = { }

-- SSL/TLS inspection
ssl = { }

-- SMB inspection
dce_smb = { }

-- File identification and processing
file_id = { rules_file = '/usr/local/etc/snort/file_magic.rules' }

-- Port scan detection
port_scan = {
    protos = 'all',
    scan_types = 'all',
    memcap = 10000000
}

-- Reputation-based filtering
-- reputation = {
--     blacklist = RULE_PATH .. '/blocklist.rules'
-- }

-- IPS rules
ips = {
    enable_builtin_rules = true,
    include = RULE_PATH .. '/snort3-community.rules',
    variables = {
        nets = { HOME_NET = HOME_NET, EXTERNAL_NET = EXTERNAL_NET },
        ports = {
            HTTP_PORTS = '80 8080 8443',
            SSH_PORTS = '22',
            DNS_PORTS = '53'
        }
    }
}

-- Alert output
alert_fast = {
    file = true,
    packet = false,
    limit = 100
}

-- Unified2 output for Barnyard2/SIEM integration
-- alert_unified2 = { limit = 128 }

-- JSON alert output
alert_json = {
    file = true,
    limit = 100,
    fields = 'timestamp pkt_num proto pkt_gen pkt_len dir src_addr src_port dst_addr dst_port service rule action'
}

-- Syslog output
-- alert_syslog = { level = 'info', facility = 'local1' }

LUAEOF
```

### Paso 4: Descargar y Configurar Conjuntos de Reglas

```bash
# Download Snort 3 Community Rules
wget https://www.snort.org/downloads/community/snort3-community-rules.tar.gz
tar xzf snort3-community-rules.tar.gz
sudo cp snort3-community-rules/snort3-community.rules /usr/local/etc/snort/rules/

# Install PulledPork 3 for automated rule management
git clone https://github.com/shirkdog/pulledpork3.git
cd pulledpork3
sudo python3 setup.py install

# Configure PulledPork
sudo tee /usr/local/etc/pulledpork3/pulledpork.conf << 'EOF'
registered_ruleset = true
oinkcode = <YOUR_OINK_CODE>
snort_path = /usr/local/bin/snort
local_rules = /usr/local/etc/snort/rules/local.rules
sorule_path = /usr/local/etc/snort/so_rules/
snort_version = 3.0.0.0
blocklist_path = /usr/local/etc/snort/lists/
pid_path = /var/run/snort.pid
ips_policy = balanced
EOF

# Run PulledPork to fetch and process rules
sudo pulledpork3 -c /usr/local/etc/pulledpork3/pulledpork.conf
```

### Paso 5: Escribir Reglas Personalizadas de Detección

```bash
# Create local rules file
sudo tee /usr/local/etc/snort/rules/local.rules << 'EOF'
# Detect reverse shell on common ports
alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (
    msg:"LOCAL Possible Reverse Shell on port 4444";
    flow:established,to_server;
    content:"/bin/sh"; nocase;
    sid:1000001; rev:1;
    classtype:trojan-activity;
    priority:1;
)

# Detect Mimikatz execution indicators over SMB
alert tcp any any -> $HOME_NET 445 (
    msg:"LOCAL Mimikatz Lateral Movement via SMB";
    flow:established,to_server;
    content:"|FF|SMB";
    content:"mimikatz"; nocase; distance:0;
    sid:1000002; rev:1;
    classtype:trojan-activity;
    priority:1;
)

# Detect DNS tunneling (high-entropy long subdomain queries)
alert udp $HOME_NET any -> any 53 (
    msg:"LOCAL Possible DNS Tunneling - Long Query Name";
    content:"|01 00|"; offset:2; depth:2;
    byte_test:1,>,50,12;
    sid:1000003; rev:1;
    classtype:policy-violation;
    priority:2;
)

# Detect cleartext password transmission via FTP
alert tcp $HOME_NET any -> any 21 (
    msg:"LOCAL FTP Cleartext Password Detected";
    flow:established,to_server;
    content:"PASS "; depth:5;
    sid:1000004; rev:1;
    classtype:policy-violation;
    priority:2;
)

# Detect potential port scan (SYN flood pattern)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (
    msg:"LOCAL Possible Port Scan SYN Flood";
    flow:stateless;
    flags:S,12;
    threshold:type both, track by_src, count 100, seconds 10;
    sid:1000005; rev:1;
    classtype:attempted-recon;
    priority:2;
)
EOF
```

### Paso 6: Validar Configuración y Ejecutar

```bash
# Validate configuration
snort -c /usr/local/etc/snort/snort.lua --daq-dir /usr/local/lib/daq -T

# Run Snort in IDS mode on the capture interface
sudo snort -c /usr/local/etc/snort/snort.lua --daq-dir /usr/local/lib/daq \
  -i eth1 -l /var/log/snort -D

# Test rules against a PCAP file
snort -c /usr/local/etc/snort/snort.lua --daq-dir /usr/local/lib/daq \
  -r test_traffic.pcap -l /var/log/snort/test/ -A fast

# Create systemd service for production deployment
sudo tee /etc/systemd/system/snort.service << 'EOF'
[Unit]
Description=Snort 3 IDS
After=network.target snort-iface.service

[Service]
Type=simple
ExecStart=/usr/local/bin/snort -c /usr/local/etc/snort/snort.lua --daq-dir /usr/local/lib/daq -i eth1 -l /var/log/snort -D
ExecReload=/bin/kill -SIGHUP $MAINPID
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl enable --now snort.service
```

### Paso 7: Monitorear Alertas y Ajustar Reglas

```bash
# View real-time alerts
tail -f /var/log/snort/alert_fast.txt

# Parse JSON alerts for analysis
cat /var/log/snort/alert_json.txt | python3 -m json.tool

# Identify top triggered rules for tuning
grep -oP 'sid:\d+' /var/log/snort/alert_fast.txt | sort | uniq -c | sort -rn | head -20

# Suppress noisy false-positive rules
sudo tee -a /usr/local/etc/snort/rules/suppress.rules << 'EOF'
suppress gen_id 1, sig_id 2100498, track by_src, ip 10.10.1.100
suppress gen_id 1, sig_id 2100366, track by_dst, ip 10.10.5.0/24
EOF

# Verify rule count and performance
snort -c /usr/local/etc/snort/snort.lua --daq-dir /usr/local/lib/daq -T 2>&1 | grep -i "rules loaded"
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **IDS vs IPS** | IDS monitorea pasivamente el tráfico y genera alertas; IPS está en línea y puede bloquear o descartar paquetes maliciosos en tiempo real |
| **Regla de Snort** | Firma de detección con encabezado (acción, protocolo, origen/destino, puertos) y opciones (coincidencias de contenido, dirección del flujo, metadatos) que activa cuando el tráfico coincide |
| **Preprocesador** | Componente de Snort que normaliza y reensambla tráfico específico de protocolos antes de la inspección de reglas, manejando fragmentación, reensamble de flujos y anomalías de protocolo |
| **DAQ (Adquisición de Datos)** | Capa abstracta en Snort 3 que se conecta con mecanismos de captura de paquetes (AF_PACKET, PCAP, NFQ) para recibir datos de red |
| **Código Oink** | Código personal registrado desde snort.org necesario para descargar reglas Snort Subscriber o registradas |
| **Umbral/Supresión** | Mecanismos de ajuste que controlan la frecuencia de alertas (umbral) o silencian completamente alertas de fuentes/destinos específicos (suprimir) |

## Herramientas y Sistemas

- **Snort 3**: Sistema abierto de detección e prevención de intrusiones basado en red con configuración en Lua y arquitectura multihilo
- **PulledPork 3**: Herramienta automatizada de gestión de reglas para Snort que descarga, procesa y despliega conjuntos de reglas con filtrado basado en políticas
- **Barnyard2**: Spooler dedicado que lee la salida binaria unified2 de Snort y escribe a bases de datos (MySQL, PostgreSQL) para integración con SIEM
- **Snorby**: Consola web de gestión de alertas de Snort que proporciona dashboards, clasificación de eventos y reportes
- **tcpreplay**: Herramienta para reproducir archivos PCAP a través de Snort para validar reglas y probar capacidades de detección

## Escenarios Comunes

### Escenario: Implementar Snort IDS en la Periferia de Red para Cumplimiento Normativo

**Contexto**: Una organización sanitaria necesita implementar un sistema de IDS de red para cumplir con los requisitos técnicos del HIPAA. El IDS debe monitorear el tráfico entre la Zona DMZ y la red interna, detectar patrones comunes de ataque y enviar alertas al SIEM existente Splunk. La red maneja aproximadamente 500 Mbps de tráfico durante horas pico.

**Enfoque**:
1. Instalar Snort 3 en un sensor dedicado con dos NICs — una para monitoreo (puerto span desde el switch core) y otra para gestión
2. Configurar DAQ AF_PACKET con un buffer circular de 512 MB para manejar el tráfico pico sin pérdidas
3. Desplegar reglas comunitarias de Snort más el conjunto de reglas Emerging Threats Open como base de detección
4. Escribir reglas personalizadas para amenazas específicas del entorno: detección de patrones de datos PHI (números SSN, MRN) saliendo de la red, acceso no autorizado a puertos DICOM/HL7 y conexiones a listas conocidas de IPs maliciosas
5. Configurar salida de alertas en formato JSON y enviar a Splunk mediante syslog usando rsyslog
6. Ejecutar Snort contra 24 horas de tráfico de base capturado para identificar falsos positivos, luego crear reglas de supresión para patrones legítimos de tráfico
7. Habilitar Snort como servicio systemd con reinicio automático y rotación de logs

**Errores Comunes**:
- Implementar todas las reglas disponibles sin ajuste, sobrecargando el sensor y la SOC con miles de falsos positivos diarios
- Olvidar desactivar el offloading de NIC, causando que Snort pierda paquetes debido a errores de checksum o marcos jumbo
- No dimensionar adecuadamente los recursos del hardware del sensor para tráfico pico, provocando pérdidas de paquetes en períodos de alta carga
- Depender únicamente de reglas comunitarias sin reglas personalizadas para amenazas específicas del entorno y requisitos normativos