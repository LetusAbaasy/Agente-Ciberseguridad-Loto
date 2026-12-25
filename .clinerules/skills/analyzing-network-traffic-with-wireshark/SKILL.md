---
name: analizando-tráfico-red-con-wireshark
description: 'Captura y analiza datos de paquetes red mediante Wireshark y tshark
  para identificar patrones maliciosos de tráfico, diagnosticar problemas de protocolo,
  extraer artefactos, y apoyar investigaciones de respuesta a incidentes en segmentos red autorizados.

  '
domain: ciberseguridad
subdomain: seguridad-red
tags:
- seguridad-red
- wireshark
- análisis-de-paquetes
- análisis-de-tráfico
- pcap
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1040
- T1071
- T1557
- T1046
---
# Análisis de tráfico red con Wireshark

## Cuándo usarlo

- Investigar intrusiones sospechosas examinando evidencia a nivel de paquete de tráfico command-and-control, exfiltración de datos, o movimiento lateral
- Diagnosticar problemas de rendimiento en la red como retransmisiones, fragmentaciones, o fallos en resolución DNS
- Analizar patrones de comunicación de malware capturando tráfico desde hosts sandboxeados o aislados
- Validar reglas de firewall y IDS confirmando qué tráfico realmente atraviesa segmentos de red
- Extraer archivos, credenciales u indicadores de compromiso (IOCs) de sesiones de red capturadas

**No usar** para capturar tráfico en redes sin autorización, interceptar comunicaciones privadas sin autoridad legal, o como sustituto de plataformas SIEM completas en supervisión de producción.

## Requisitos previos

- Wireshark 4.0+ y utilidad de línea de comandos tshark instalados
- Privilegios root/sudo o membresía en el grupo `wireshark` para capturar paquetes
- Acceso a la interfaz red (NIC física, puerto span, o tap red) del segmento monitoreado
- Espacio de disco suficiente para archivos de captura de paquetes (estimar 1 GB por minuto en enlaces gigabit activos)
- Familiaridad con protocolos TCP/IP, HTTP, DNS, TLS y SMB a nivel de paquete

## Flujo de trabajo

### Paso 1: Configura entorno de captura

Configura la interfaz de captura y filtros para el tráfico objetivo:

```bash
# List available interfaces
tshark -D

# Start capture on eth0 with a capture filter to limit scope
tshark -i eth0 -f "host 10.10.5.23 and (port 80 or port 443 or port 445)" -w /tmp/capture.pcapng

# Capture with ring buffer to manage disk usage (10 files, 100MB each)
tshark -i eth0 -b filesize:102400 -b files:10 -w /tmp/rolling_capture.pcapng

# Capture on multiple interfaces simultaneously
tshark -i eth0 -i eth1 -w /tmp/multi_interface.pcapng
```

Para Wireshark GUI, configura filtro de captura en el diálogo de Opciones de Captura antes de iniciar.

### Paso 2: Aplica Filtros de Visualización para Análisis Orientado

```bash
# Filter HTTP traffic containing suspicious user agents
tshark -r capture.pcapng -Y "http.user_agent contains \"curl\" or http.user_agent contains \"Wget\""

# Find DNS queries to suspicious TLDs
tshark -r capture.pcapng -Y "dns.qry.name contains \".xyz\" or dns.qry.name contains \".top\" or dns.qry.name contains \".tk\""

# Identify TCP retransmissions indicating network issues
tshark -r capture.pcapng -Y "tcp.analysis.retransmission"

# Filter SMB traffic for lateral movement detection
tshark -r capture.pcapng -Y "smb2.cmd == 5 or smb2.cmd == 3" -T fields -e ip.src -e ip.dst -e smb2.filename

# Find cleartext credential transmission
tshark -r capture.pcapng -Y "ftp.request.command == \"PASS\" or http.authbasic"

# Detect beaconing patterns (regular interval connections)
tshark -r capture.pcapng -Y "ip.dst == 203.0.113.50" -T fields -e frame.time_relative -e ip.src -e tcp.dstport
```

### Paso 3: Análisis Profundo por Protocolo

```bash
# Follow a TCP stream to reconstruct a conversation
tshark -r capture.pcapng -q -z follow,tcp,ascii,0

# Analyze HTTP request/response pairs
tshark -r capture.pcapng -Y "http" -T fields -e frame.time -e ip.src -e ip.dst -e http.request.method -e http.request.uri -e http.response.code

# Extract DNS query/response statistics
tshark -r capture.pcapng -q -z dns,tree

# Analyze TLS handshakes for weak cipher suites
tshark -r capture.pcapng -Y "tls.handshake.type == 2" -T fields -e ip.src -e ip.dst -e tls.handshake.ciphersuite

# SMB file access enumeration
tshark -r capture.pcapng -Y "smb2" -T fields -e frame.time -e ip.src -e ip.dst -e smb2.filename -e smb2.cmd
```

### Paso 4: Extrae Artefactos e IOCs

```bash
# Export HTTP objects (files transferred over HTTP)
tshark -r capture.pcapng --export-objects http,/tmp/http_objects/

# Export SMB objects (files transferred over SMB)
tshark -r capture.pcapng --export-objects smb,/tmp/smb_objects/

# Extract all unique destination IPs for threat intelligence lookup
tshark -r capture.pcapng -T fields -e ip.dst | sort -u > unique_dest_ips.txt

# Extract SSL/TLS certificate information
tshark -r capture.pcapng -Y "tls.handshake.type == 11" -T fields -e x509sat.uTF8String -e x509ce.dNSName

# Extract all URLs accessed
tshark -r capture.pcapng -Y "http.request" -T fields -e http.host -e http.request.uri | sort -u > urls.txt

# Hash extracted files for IOC matching
find /tmp/http_objects/ -type f -exec sha256sum {} \; > extracted_file_hashes.txt
```

### Paso 5: Análisis Estadístico y Detección de Anomalías

```bash
# Protocol hierarchy statistics
tshark -r capture.pcapng -q -z io,phs

# Conversation statistics sorted by bytes
tshark -r capture.pcapng -q -z conv,tcp -z conv,udp

# Identify top talkers
tshark -r capture.pcapng -q -z endpoints,ip

# IO graph data (packets per second)
tshark -r capture.pcapng -q -z io,stat,1,"COUNT(frame) frame"

# Detect port scanning patterns
tshark -r capture.pcapng -Y "tcp.flags.syn == 1 and tcp.flags.ack == 0" -T fields -e ip.src -e tcp.dstport | sort | uniq -c | sort -rn | head -20
```

### Paso 6: Genera Informes y Exporta Evidencia

```bash
# Export filtered packets to a new PCAP for evidence preservation
tshark -r capture.pcapng -Y "ip.addr == 10.10.5.23 and tcp.port == 4444" -w evidence_c2_traffic.pcapng

# Generate packet summary in CSV format
tshark -r capture.pcapng -T fields -E header=y -E separator=, -e frame.number -e frame.time -e ip.src -e ip.dst -e ip.proto -e tcp.srcport -e tcp.dstport -e frame.len > traffic_summary.csv

# Create PDML (XML) output for programmatic analysis
tshark -r capture.pcapng -T pdml > capture_analysis.xml

# Calculate capture file hash for chain of custody
sha256sum capture.pcapng > capture_hash.txt
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Filtro de Captura (BPF)** | Sintaxis Berkeley Packet Filter aplicada en tiempo de captura para limitar qué paquetes se registran, reduciendo tamaño del archivo y mejorando el rendimiento |
| **Filtro de Visualización** | Sintaxis específica de Wireshark aplicada a paquetes ya capturados para análisis enfocado sin alterar el archivo de captura |
| **PCAPNG** | Formato de captura de paquetes de próxima generación que soporta múltiples interfaces, resolución de nombres, anotaciones y metadatos en un solo archivo |
| **Flujo TCP** | Secuencia reasamblada de segmentos TCP que representa una conversación bidireccional completa entre dos endpoints |
| **Dissector de Protocolo** | Módulo de Wireshark que decodifica campos y estructura específicos de un protocolo, permitiendo inspección profunda del contenido de los paquetes |
| **IO Graph** | Visualización en serie temporal de tasas de paquetes o bytes durante la duración de la captura, útil para identificar picos de tráfico o beaconing |

## Herramientas y Sistemas

- **Wireshark 4.0+**: Analizador de paquetes basado en GUI con dissectores de protocolo para más de 3,000 protocolos, reensamblaje de streams y capacidades de exportación
- **tshark**: Versión de línea de comandos de Wireshark para capturas headless, procesamiento por lotes y pipelines de análisis automatizados
- **tcpdump**: Herramienta ligera de captura de paquetes para capturas rápidas en sistemas remotos sin dependencias GUI
- **mergecap**: Utilidad de Wireshark para combinar múltiples archivos de captura en un solo PCAP para análisis unificado
- **editcap**: Utilidad de Wireshark para dividir, filtrar y convertir entre formatos de archivo de captura

## Escenarios Comunes

### Escenario: Investigación de Exfiltración de Datos mediante Tunneling DNS

**Contexto**: El equipo del SOC detectó un volumen inusualmente alto de consultas DNS desde una workstation (10.10.3.45) hacia un dominio externo. La alerta del SIEM marcó consultas DNS promediando 200 por minuto, comparado con la baseline de 15. Se inició una captura de paquetes desde el tap red en la VLAN de la workstation.

**Enfoque**:
1. Capturar tráfico de la subred de la workstation mediante `tshark -i eth2 -f "host 10.10.3.45 and port 53" -w dns_exfil_investigation.pcapng`
2. Analizar patrones de consultas DNS: `tshark -r dns_exfil_investigation.pcapng -Y "dns.qry.name contains \"suspect-domain.xyz\"" -T fields -e frame.time -e dns.qry.name`
3. Examinar etiquetas de subdominios para datos codificados (subdominios largos con apariencia base64 indican tunneling): `tshark -r dns_exfil_investigation.pcapng -Y "dns.qry.type == 16" -T fields -e dns.qry.name -e dns.txt`
4. Calcular el volumen de datos sumando las longitudes de nombres de consulta para estimar la banda ancha de exfiltración
5. Extraer nombres de consultas únicos y decodificar subdominios base64 para recuperar el contenido exfiltrado
6. Exportar paquetes evidencia a un PCAP separado y generar hash SHA-256 para cadena de custodia

**Errores comunes**:
- Capturar tráfico no filtrado en una red activa, resultando en agotamiento del espacio de disco antes de recoger datos relevantes
- Usar filtros de visualización en lugar de filtros de captura, generando archivos masivos que son lentos al procesar
- Ignorar tráfico DNS cifrado (DoH/DoT) que bypassa la captura tradicional en puerto 53
- Fallar en establecer el hash del archivo de captura y documentación de cadena de custodia para evidencia forense

## Formato de salida

```
## Traffic Analysis Report

**Case ID**: IR-2024-0847
**Capture File**: dns_exfil_investigation.pcapng
**SHA-256**: a3f2b8c1d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1
**Duration**: 2024-03-15 14:00:00 to 14:45:00 UTC
**Source Interface**: eth2 (VLAN 30 span port)

### Findings

**1. DNS Tunneling Confirmed**
- Source: 10.10.3.45
- Destination DNS: 8.8.8.8 (forwarded to ns1.suspect-domain.xyz)
- Query volume: 9,247 queries in 45 minutes (205/min vs 15/min baseline)
- Average subdomain label length: 63 characters (base64-encoded data)
- Estimated data exfiltrated: ~2.3 MB via TXT record responses

**2. Indicators of Compromise**
- Domain: suspect-domain.xyz (registered 3 days prior)
- Nameserver: ns1.suspect-domain.xyz (203.0.113.50)
- Query pattern: TXT record requests with base64-encoded subdomains
- Response pattern: TXT records containing base64-encoded payloads
```