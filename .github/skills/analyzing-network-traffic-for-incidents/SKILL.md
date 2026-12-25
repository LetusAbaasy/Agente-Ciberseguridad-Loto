---
name: analizando-tráfico-red-para-incidencias
description: 'Analizar capturas de tráfico red y datos de flujo para identificar la actividad del adversario durante incidentes de seguridad, incluyendo comunicaciones command-and-control, movimiento lateral, exfiltración de datos y intentos de explotación. Utiliza Wireshark, Zeek y técnicas de análisis de NetFlow. Activa para solicitudes relacionadas con el análisis de tráfico red, investigación de capturas de paquetes, análisis de PCAP, forense informática red, detección de tráfico C2 o detección de exfiltración.

  '
domain: ciberseguridad
subdomain: respuesta-a-incidencias
tags:
- forense-red
- análisis-de-pcap
- wireshark
- zeek
- análisis-de-tráfico
mitre_attack:
- T1071
- T1095
- T1573
- T1572
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---
# Análisis de tráfico red para incidentes

## Cuándo usarlo

- Alertas SIEM en patrones anómalos de tráfico red que requieren una investigación más profunda
- Se sospecha beaconing C2 y se necesita confirmación mediante análisis a nivel de paquete
- El volumen o destino de la exfiltración de datos debe cuantificarse con evidencia de red
- El movimiento lateral entre sistemas necesita ser rastreado mediante conexiones de red
- Una alerta de IDS/IPS requiere validación a nivel de paquete para confirmar o descartar

**No usar** para análisis forense basado en host (ejecución del proceso, artefactos del sistema de archivos); utilizar herramientas de forense informática de endpoint en su lugar.

## Requisitos previos

- Infraestructura completa de captura de paquetes (PCAP) o capacidad de captura bajo demanda (red tap, puerto SPAN)
- Wireshark instalado en la estación de análisis con conocimiento adecuado de filtros de visualización
- Zeek (anteriormente Bro) desplegado para generar metadatos de red (conn.log, dns.log, http.log, ssl.log)
- Recopilación de datos NetFlow/IPFIX desde dispositivos de red para análisis de flujo de tráfico
- Diagrama de arquitectura de red mostrando el diseño VLAN, ubicación del firewall y puntos de supervisión
- Flujos de inteligencia de amenazas para correlacionar indicadores observados con evidencia de red

## Flujo de trabajo

### Paso 1: Capturar o Obtener tráfico de red

Obtener los datos pertinentes de tráfico para la investigación:

**Captura en tiempo real (si el incidente está activo):**
```bash
# Capture on specific interface filtering by host
tcpdump -i eth0 -w capture.pcap host 10.1.5.42

# Capture C2 traffic to specific external IP
tcpdump -i eth0 -w c2_traffic.pcap host 185.220.101.42

# Capture with rotation (1GB files, keep 10)
tcpdump -i eth0 -w capture_%Y%m%d%H%M.pcap -C 1000 -W 10
```

**De infraestructura existente:**
- Exportar PCAP desde un dispositivo de captura de paquetes completo (Arkime/Moloch, ExtraHop, Corelight)
- Obtener registros Zeek del clúster Zeek para el período de tiempo de la investigación
- Exportar datos NetFlow desde dispositivos de red para análisis a nivel de flujo

### Paso 2: Identificar comunicaciones C2

Detectar patrones de tráfico command-and-control:

**Detección de beaconing (Zeek conn.log):**
```bash
# Extract connections to external IPs with regular intervals
cat conn.log | zeek-cut ts id.orig_h id.resp_h id.resp_p duration orig_bytes resp_bytes \
  | awk '$4 ~ /^185\.220/' | sort -t. -k1,1n -k2,2n
```

**Análisis de beaconing con Wireshark:**
```
# Filter for traffic to suspected C2 IP
ip.addr == 185.220.101.42

# Filter HTTPS traffic to non-standard ports
tcp.port != 443 && ssl

# Filter DNS queries for suspicious domains
dns.qry.name contains "evil" or dns.qry.name matches "^[a-z0-9]{32}\."

# Filter HTTP POST (common C2 check-in method)
http.request.method == "POST" && ip.dst == 185.220.101.42
```

Características de beaconing a identificar:
- Intervalos regulares entre conexiones (por ejemplo, cada 60 segundos con un 10-15% de jitter)
- Tamaños consistentes de paquetes en solicitudes y respuestas
- HTTPS hacia IPs externas no asociadas con CDNs o servicios legítimos
- Consultas DNS con subdominios de alto entropía (indicador de tunneling DNS)

### Paso 3: Analizar tráfico de movimiento lateral

Rastrear el movimiento del adversario entre sistemas internos:

```
Key protocols for lateral movement detection:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
SMB (TCP 445):     PsExec, file share access, ransomware propagation
RDP (TCP 3389):    Remote desktop sessions
WinRM (TCP 5985):  PowerShell remoting
WMI (TCP 135):     Remote command execution
SSH (TCP 22):      Linux lateral movement
DCE/RPC (TCP 135): DCOM-based lateral movement
```

**Filtros Wireshark para movimiento lateral:**
```
# SMB lateral movement
smb2 && ip.src == 10.1.5.42 && ip.dst != 10.1.5.42

# RDP connections from compromised host
tcp.dstport == 3389 && ip.src == 10.1.5.42

# Kerberos ticket requests (potential pass-the-ticket)
kerberos.msg_type == 12 && ip.src == 10.1.5.42

# NTLM authentication (potential pass-the-hash)
ntlmssp.auth.username && ip.src == 10.1.5.42
```

### Paso 4: Detectar exfiltración de datos

Identificar transferencias no autorizadas de datos saliendo de la red:

```
# Identify large outbound transfers in Zeek conn.log
cat conn.log | zeek-cut ts id.orig_h id.resp_h id.resp_p orig_bytes \
  | awk '$5 > 100000000' | sort -t$'\t' -k5 -rn

# DNS tunneling detection (high volume of TXT queries)
cat dns.log | zeek-cut query qtype | grep TXT | cut -f1 \
  | rev | cut -d. -f1,2 | rev | sort | uniq -c | sort -rn | head

# Unusual protocol usage (ICMP tunneling, DNS over HTTPS)
cat conn.log | zeek-cut proto id.resp_p orig_bytes | awk '$1 == "icmp" && $3 > 1000'
```

**Filtros Wireshark para exfiltración:**
```
# Large HTTP POST uploads
http.request.method == "POST" && tcp.len > 10000

# FTP data transfers
ftp-data && ip.src == 10.0.0.0/8

# DNS with large TXT responses (tunneling)
dns.resp.type == 16 && dns.resp.len > 200
```

### Paso 5: Extraer y correlacionar IOCs

Extraer indicadores basados en tráfico del análisis:

- IPs externas a las que se conectaron hosts comprometidos
- Dominios resueltos mediante DNS durante el período de incidente
- URLs accedidas mediante HTTP/HTTPS (si hay inspección SSL activa)
- Detalles de certificados TLS (sujeto, emisor, número serial, hashes JA3/JA3S)
- Strings User-Agent de solicitudes HTTP
- Transferencias de archivos capturadas en PCAP (extraer mediante la función Export Objects de Wireshark)

### Paso 6: Documentar hallazgos forenses de red

Compilar el análisis en un informe estructurado con referencias a evidencia:

- Referenciar archivos PCAP específicos, números de marco y timestamps para cada hallazgo
- Incluir capturas de paquetes clave como pantallazos o PDFs exportados
- Mapear la actividad de red al cronograma del incidente
- Correlacionar hallazgos de red con evidencia basada en host de forense informática

## Conceptos clave

| Término | Definición |
|---------|------------|
| **PCAP (Packet Capture)** | Formato de archivo que almacena paquetes raw capturados desde una interfaz de red para análisis sin conexión |
| **Beaconing** | Conexiones periódicas y regulares de un host comprometido a un servidor C2, identificables por intervalos de tiempo consistentes |
| **JA3/JA3S** | Método de huella digital TLS basado en los parámetros del ClientHello y ServerHello; único por aplicación |
| **NetFlow/IPFIX** | Metadatos de tráfico red (fuente, destino, puertos, bytes, duración) recopilados por routers y switches sin captura completa de paquetes |
| **Tunneling DNS** | Técnica que codifica datos en consultas y respuestas DNS para exfiltrar datos o mantener C2 mediante el protocolo DNS |
| **Red Tap** | Dispositivo hardware que crea una copia exacta del tráfico red para supervisión sin afectar el rendimiento de la red |
| **Registros Zeek** | Registros estructurados generados por el marco de análisis de red Zeek cubriendo conexiones, DNS, HTTP, SSL y más |

## Herramientas & sistemas

- **Wireshark**: Analizador open-source de paquetes para inspección profunda de protocolos de red a nivel de paquete
- **Zeek (anteriormente Bro)**: Marco de análisis de red que genera registros estructurados de metadatos de tráfico residente o capturado
- **Arkime (anteriormente Moloch)**: Plataforma open-source para captura completa y búsqueda de paquetes, ideal para forense informática a gran escala
- **NetworkMiner**: Herramienta de análisis forense red para extraer archivos, imágenes y credenciales de archivos PCAP
- **RITA (Real Intelligence amenaza Analytics)**: Herramienta open-source para detección de beaconing y análisis de tunneling DNS basada en registros Zeek

## Escenarios comunes

### Escenario: Confirmar beaconing C2 y cuantificar exfiltración

**Contexto**: EDR detecta un proceso sospechoso en una estación de trabajo pero no puede determinar el volumen de datos exfiltrados. El equipo red proporciona PCAP desde el dispositivo de captura completo cubriendo el período del incidente.

**Enfoque**:
1. Filtrar el PCAP para tráfico del host comprometido hacia destinos externos
2. Identificar el canal C2 mediante análisis de patrones de conexión (detección de beaconing)
3. Extraer certificado TLS y hash JA3 de la conexión C2 para generar IOCs
4. Calcular los bytes totales transferidos hacia la infraestructura C2 durante la duración del incidente
5. Comprobar por canales adicionales de exfiltración (tunneling DNS, subidas a servicios en la nube)
6. Extraer cualquier archivo no cifrado transferido mediante la función Export Objects de Wireshark

**Errores comunes**:
- Analizar solo tráfico HTTP cuando el C2 opera sobre HTTPS sin inspección SSL
- Ignorar tunneling DNS porque el volumen de datos por consulta es pequeño (pero total en el tiempo es significativo)
- No correlacionar timestamps de red con timestamps del endpoint (desfases horarios)
- Olvidar servicios en la nube legítimos abusados para exfiltración (OneDrive, Google Drive, Dropbox)

## Formato de salida

```
NETWORK TRAFFIC ANALYSIS REPORT
=================================
Incident:         INC-2025-1547
Analyst:          [Name]
Capture Source:   Arkime full packet capture
Analysis Period:  2025-11-15 14:00 UTC - 2025-11-15 18:00 UTC
Total PCAP Size:  4.7 GB

C2 COMMUNICATIONS
Source:           10.1.5.42 (WKSTN-042)
Destination:      185.220.101.42:443 (HTTPS)
Beacon Interval:  60 seconds Â± 12% jitter
Sessions:         237 connections over 4 hours
JA3 Hash:         a0e9f5d64349fb13191bc781f81f42e1
TLS Certificate:  CN=update.evil[.]com (self-signed)
Total Data Sent:  147 MB (outbound)
Total Data Recv:  2.3 MB (inbound - commands)

LATERAL MOVEMENT
10.1.5.42 â†’ 10.1.10.15 (SMB, TCP 445) - 14:35 UTC
10.1.5.42 â†’ 10.1.10.20 (RDP, TCP 3389) - 14:42 UTC
10.1.5.42 â†’ 10.1.1.5  (LDAP, TCP 389) - 15:10 UTC

EXFILTRATION SUMMARY
Protocol:         HTTPS to C2 server
Volume:           147 MB outbound
Duration:         14:23 UTC - 18:00 UTC
Files Extracted:  [list if recoverable from unencrypted channels]

DNS ANALYSIS
Suspicious Queries: 0 DNS tunneling indicators
DGA Detection:      0 algorithmically generated domains

EVIDENCE REFERENCES
PCAP File:        INC-2025-1547_capture.pcap (SHA-256: ...)
Zeek Logs:        /logs/zeek/2025-11-15/ (conn.log, ssl.log, dns.log)
```