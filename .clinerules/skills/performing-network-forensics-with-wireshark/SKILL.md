---
name: realizacion-de-forense-de-red-con-wireshark
description: Captura y analiza el tráfico de red utilizando Wireshark y tshark para reconstruir eventos de red a partir de archivos PCAP/PCAPNG, extraer archivos y credenciales transferidas e identificar comunicaciones de comando y control. Úsalo al analizar tráfico capturado de un incidente de seguridad, reconstruir exfiltración de datos o encontrar indicadores de compromiso de red durante el análisis de malware.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forense
- forense-de-red
- wireshark
- pcap
- analisis-de-paquetes
- analisis-de-trafico
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1005
- T1074
- T1119
- T1070
- T1059
---

# Realización de forense de red con Wireshark

## Cuándo usar
- Al analizar tráfico de red capturado (archivos PCAP) de un incidente de seguridad
- Para identificar comunicaciones de comando y control (C2) en el tráfico capturado
- Al reconstruir actividades de exfiltración de datos a partir de capturas de paquetes
- Durante el análisis de malware para identificar indicadores de compromiso de red
- Para extraer archivos, credenciales y artefactos transferidos a través de la red

## Requisitos previos
- Wireshark o `tshark` instalados para el análisis de paquetes
- Archivos PCAP/PCAPNG provenientes de capturas de red (`tcpdump`, Wireshark, TAP de red)
- NetworkMiner para la extracción automatizada de artefactos
- Memoria RAM suficiente para archivos de captura grandes (los PCAP de 1 GB+ requieren 8 GB+ de RAM)
- Conocimiento de los protocolos TCP/IP, HTTP, DNS y TLS
- Bases de datos GeoIP para la geolocalización de direcciones IP

## Flujo de trabajo

### Paso 1: Preparar y validar el archivo de captura

```bash
# Install Wireshark and tshark
sudo apt-get install wireshark tshark

# Verify the PCAP file
capinfos /cases/case-2024-001/network/capture.pcap

# Output includes: file type, packet count, capture duration, data size
# Example output:
# File name:           capture.pcap
# File type:           Wireshark/tcpdump/... - pcap
# Number of packets:   1,245,678
# File size:           856 MB
# Data size:           823 MB
# Capture duration:    3600.123456 seconds
# First packet time:   2024-01-15 14:00:00.000000
# Last packet time:    2024-01-15 15:00:00.000000

# Hash the PCAP for integrity
sha256sum /cases/case-2024-001/network/capture.pcap \
   > /cases/case-2024-001/network/pcap_hash.txt

# Get a protocol hierarchy statistics overview
tshark -r /cases/case-2024-001/network/capture.pcap -q -z io,phs
```

### Paso 2: Filtrar e identificar tráfico sospechoso

```bash
# Extract conversation statistics
tshark -r /cases/case-2024-001/network/capture.pcap -q -z conv,tcp

# Find top talkers by bytes transferred
tshark -r /cases/case-2024-001/network/capture.pcap -q -z endpoints,ip \
   | sort -t$'\t' -k3 -rn | head -20

# Filter for DNS queries (potential C2 or exfiltration)
tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "dns.qr == 0" \
   -T fields -e frame.time -e ip.src -e dns.qry.name \
   > /cases/case-2024-001/analysis/dns_queries.txt

# Find DNS queries to unusual TLDs or long domain names (DNS tunneling)
tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "dns.qr == 0 && dns.qry.name matches \"[a-z0-9]{30,}\"" \
   -T fields -e frame.time -e ip.src -e dns.qry.name \
   > /cases/case-2024-001/analysis/suspicious_dns.txt

# Filter HTTP traffic
tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "http.request" \
   -T fields -e frame.time -e ip.src -e ip.dst -e http.request.method \
   -e http.host -e http.request.uri -e http.user_agent \
   > /cases/case-2024-001/analysis/http_requests.txt

# Find connections to known malicious ports
tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "tcp.dstport == 4444 || tcp.dstport == 8080 || tcp.dstport == 1337 || tcp.dstport == 6667" \
   -T fields -e frame.time -e ip.src -e ip.dst -e tcp.dstport \
   > /cases/case-2024-001/analysis/suspicious_ports.txt

# Detect beaconing patterns (regular interval connections)
tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "ip.dst == 185.0.0.1" \
   -T fields -e frame.time_epoch \
   > /tmp/beacon_times.txt
```

### Paso 3: Extraer archivos y objetos del tráfico

```bash
# Export HTTP objects (files transferred over HTTP)
tshark -r /cases/case-2024-001/network/capture.pcap \
   --export-objects http,/cases/case-2024-001/analysis/http_objects/

# Export SMB objects
tshark -r /cases/case-2024-001/network/capture.pcap \
   --export-objects smb,/cases/case-2024-001/analysis/smb_objects/

# Export DICOM objects (medical imaging)
tshark -r /cases/case-2024-001/network/capture.pcap \
   --export-objects dicom,/cases/case-2024-001/analysis/dicom_objects/

# Export FTP data transfers
tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "ftp-data" \
   -T fields -e ftp-data.data \
   --export-objects ftp-data,/cases/case-2024-001/analysis/ftp_objects/

# Hash all extracted objects
find /cases/case-2024-001/analysis/http_objects/ -type f -exec sha256sum {} \; \
   > /cases/case-2024-001/analysis/extracted_file_hashes.txt

# Check extracted file hashes against VirusTotal
while read hash filepath; do
   echo "Checking $filepath ($hash)"
   curl -s "https://www.virustotal.com/api/v3/files/$hash" \
      -H "x-apikey: YOUR_API_KEY" | python3 -c "
import json,sys
data=json.load(sys.stdin)
if 'data' in data:
   stats=data['data']['attributes']['last_analysis_stats']
   print(f'  Malicious: {stats[\"malicious\"]}, Undetected: {stats[\"undetected\"]}')
else:
   print('  Not found on VT')
"
done < /cases/case-2024-001/analysis/extracted_file_hashes.txt
```

### Paso 4: Reconstruir flujos TCP y sesiones

```bash
# Follow a specific TCP stream (stream index 42)
tshark -r /cases/case-2024-001/network/capture.pcap \
   -q -z "follow,tcp,ascii,42" \
   > /cases/case-2024-001/analysis/stream_42.txt

# Extract all HTTP request-response pairs for a suspicious host
tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "http && ip.addr == 185.0.0.1" \
   -T fields -e frame.time -e http.request.method -e http.host \
   -e http.request.uri -e http.response.code -e http.content_length \
   > /cases/case-2024-001/analysis/suspicious_http.txt

# Extract TLS/SSL certificate information
tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "tls.handshake.type == 11" \
   -T fields -e ip.dst -e tls.handshake.certificate \
   > /cases/case-2024-001/analysis/tls_certs.txt

# Extract TLS SNI (Server Name Indication) values
tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "tls.handshake.extensions_server_name" \
   -T fields -e frame.time -e ip.src -e ip.dst \
   -e tls.handshake.extensions_server_name \
   > /cases/case-2024-001/analysis/tls_sni.txt

# Extract credentials from unencrypted protocols
tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "ftp.request.command == \"USER\" || ftp.request.command == \"PASS\"" \
   -T fields -e frame.time -e ip.src -e ftp.request.command -e ftp.request.arg

tshark -r /cases/case-2024-001/network/capture.pcap \
   -Y "http.authorization" \
   -T fields -e frame.time -e ip.src -e http.host -e http.authorization
```

### Paso 5: Usar NetworkMiner para análisis automatizado

```bash
# Install NetworkMiner (Mono required on Linux)
sudo apt-get install mono-complete
wget https://www.netresec.com/?download=NetworkMiner -O NetworkMiner.zip
unzip NetworkMiner.zip -d /opt/NetworkMiner/

# Run NetworkMiner
mono /opt/NetworkMiner/NetworkMiner.exe /cases/case-2024-001/network/capture.pcap

# NetworkMiner automatically extracts:
# - Host inventory (OS fingerprinting, open ports)
# - Files transferred over HTTP, FTP, SMB, TFTP
# - Images from web traffic
# - Credentials (plaintext and NTLM hashes)
# - DNS records
# - Session parameters
# - Anomalies and alerts
```

### Paso 6: Generar el informe de forense de red

```bash
# Compile findings
cat << 'EOF' > /cases/case-2024-001/analysis/network_forensics_report.txt
NETWORK FORENSICS ANALYSIS REPORT
===================================
Case: 2024-001
Capture File: capture.pcap (856 MB, 1,245,678 packets)
Capture Period: 2024-01-15 14:00 to 15:00 UTC
Analyst: [Examiner Name]

TRAFFIC OVERVIEW:
  Total packets: 1,245,678
  Unique source IPs: 45
  Unique destination IPs: 234
  Protocols: TCP (78%), UDP (18%), ICMP (2%), Other (2%)

C2 COMMUNICATION:
  Destination: 185.0.0.1:443
  Beaconing interval: ~60 seconds
  Total connections: 58
  Data transferred: 4.2 MB outbound, 12.3 MB inbound
  TLS SNI: update-service.malware-c2.com

EXFILTRATION:
  Method: HTTPS POST to 185.0.0.1
  Volume: 4.2 MB over 45 minutes
  Files: 3 ZIP archives extracted from HTTP objects

DNS TUNNELING:
  Suspicious queries to: data.evil-dns.com
  Average subdomain length: 45 characters
  Query count: 1,234 (normal baseline: 50)
EOF
```

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| PCAP/PCAPNG | Formatos de archivo de captura de paquetes que almacenan tráfico de red sin procesar |
| Flujo TCP (TCP stream) | Comunicación bidireccional completa entre dos endpoints |
| Inspección profunda de paquetes | Análisis del contenido de la carga útil del paquete más allá de la información del encabezado |
| Beaconing | Conexiones periódicas desde malware hacia servidores C2 a intervalos regulares |
| Túneles DNS | Codificación de datos dentro de consultas DNS para exfiltración encubierta |
| TLS/SNI | Indicación de nombre de servidor (Server Name Indication) que revela el host destino en conexiones cifradas |
| Flujo de red | Resumen de la comunicación entre endpoints (IP, puertos, bytes, duración) |
| Jerarquía de protocolos | Desglose estadístico de los protocolos presentes en una captura |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Wireshark | Analizador de paquetes con interfaz gráfica y disección profunda de protocolos |
| tshark | Versión de línea de comandos de Wireshark para análisis mediante scripts |
| NetworkMiner | Análisis forense de red automatizado y extracción de archivos |
| tcpdump | Utilidad de captura de paquetes por línea de comandos |
| zeek (Bro) | Monitor de seguridad de red que genera registros estructurados de conexiones |
| ngrep | Utilidad grep de red para coincidencia de patrones en el contenido de paquetes |
| capinfos | Utilidad de estadísticas y metadatos para archivos PCAP |
| mergecap | Combina múltiples archivos PCAP en una sola captura |

## Escenarios comunes

**Escenario 1: Análisis de comunicaciones C2 de malware**
Carga el PCAP en Wireshark, identifica patrones de beaconing hacia direcciones IP externas, examina los certificados TLS en busca de emisores autofirmados o inusuales, extrae datos HTTP POST que contengan comandos codificados y correlaciona las IP de C2 con fuentes de inteligencia de amenazas.

**Escenario 2: Detección de exfiltración de datos**
Analiza las estadísticas de tráfico en busca de transferencias salientes inusualmente grandes, examina las longitudes de las consultas DNS para detectar indicadores de túneles DNS, rastrea cargas de archivos por FTP y HTTP hacia servidores externos y reconstruye los archivos exfiltrados a partir de los datos de los paquetes.

**Escenario 3: Movimiento lateral en una red empresarial**
Filtra tráfico SMB, RDP, WMI y PSExec entre hosts internos, identifica patrones de uso de credenciales en múltiples sistemas, traza la ruta de propagación del atacante a través de la red y correlaciona con eventos de autenticación en el registro de eventos de Windows.

**Escenario 4: Reconstrucción de ataques a aplicaciones web**
Filtra el tráfico HTTP hacia el servidor web, identifica intentos de inyección SQL, XSS y traversal de directorios, sigue el flujo TCP del exploit exitoso, extrae webshells o cargas útiles subidas y documenta la cadena de ataque para el informe del incidente.

## Formato de salida

```
Network Forensics Summary:
  Capture: capture.pcap
  Duration: 1 hour (14:00-15:00 UTC, 2024-01-15)
  Packets: 1,245,678 | Size: 856 MB

  Top Suspicious Connections:
    192.168.1.50 -> 185.0.0.1:443   (C2, 58 connections, 4.2MB out)
    192.168.1.50 -> 10.0.0.25:445   (SMB lateral movement)
    192.168.1.50 -> 10.0.0.30:3389  (RDP lateral movement)

  Extracted Artifacts:
    Files:        23 (3 malicious per VT)
    Credentials:  2 plaintext FTP logins
    DNS Queries:  1,234 suspicious (possible tunneling)
    TLS Certs:    5 self-signed certificates

  IOCs Identified:
    IPs:     185.0.0.1, 203.0.113.50
    Domains: update-service.malware-c2.com, data.evil-dns.com
    Hashes:  3 file hashes flagged as malware
```