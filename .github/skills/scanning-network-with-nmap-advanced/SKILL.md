---
name: escaneo-red-con-nmap-avanzado
description: 'Realiza reconocimiento avanzado de red utilizando el Motor de Scripts de
  Nmap (NSE), controles de temporización, evasión de firewall/IDS y análisis de salida
  estructurada para descubrir hosts, enumerar versiones de servicios, detectar vulnerabilidades
  y realizar fingerprinting de sistemas operativos. Úsese durante pruebas de penetración
  autorizadas o evaluaciones empresariales de descubrimiento de activos que requieran
  evasión de escaneo, comprobaciones de vulnerabilidades NSE o salida alimentada a un
  flujo de gestión de vulnerabilidades.

  '
domain: cybersecurity
subdomain: network-security
tags:
- seguridad-red
- nmap
- escaneo-puertos
- enumeracion-servicios
- reconocimiento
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
- T1595
---
# Escaneo de red con técnicas avanzadas de Nmap

## Cuándo usar

- Al realizar descubrimiento integral de activos en grandes redes empresariales durante evaluaciones autorizadas
- Al enumerar versiones y configuraciones de servicios para identificar software desactualizado o vulnerable
- Al evadir reglas de firewall e IDS durante pruebas de penetración autorizadas usando técnicas de evasión de escaneo
- Al programar comprobaciones automatizadas de vulnerabilidades utilizando el Motor de Scripts de Nmap (NSE)
- Al generar salida de escaneo estructurada para integración en flujos de gestión de vulnerabilidades

**No usar** contra redes sin autorización explícita por escrito, en sistemas de producción durante horas pico sin aprobación, ni para causar denegación de servicio mediante tiempos de escaneo agresivos.

## Prerrequisitos

- Nmap 7.90+ instalado (`nmap --version` para verificar)
- Privilegios de root/sudo para escaneos SYN, detección de sistema operativo y técnicas de paquetes sin procesar (raw packets)
- Autorización por escrito que especifique los rangos IP dentro del alcance y cualquier host excluido
- Acceso de red a los rangos objetivo (VPN, conexión directa o host de salto)
- Familiaridad con protocolos TCP/IP y asignaciones de puertos comunes

## Flujo de trabajo

### Paso 1: Descubrimiento de hosts con múltiples sondas

Utilice descubrimiento por capas para encontrar hosts activos incluso cuando ICMP está bloqueado:

```bash
# ARP discovery for local subnet (most reliable on LAN)
nmap -sn -PR 192.168.1.0/24 -oA discovery_arp

# Combined ICMP + TCP + UDP probes for remote networks
nmap -sn -PE -PP -PS21,22,25,80,443,445,3389,8080 -PU53,161,500 10.0.0.0/16 -oA discovery_combined

# List scan to resolve DNS names without sending packets to targets
nmap -sL 10.0.0.0/24 -oN dns_resolution.txt
```

Consolide los resultados en un archivo de hosts activos:

```bash
grep "Host:" discovery_combined.gnmap | awk '{print $2}' | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n > live_hosts.txt
```

### Paso 2: Escaneo de puertos con ajuste de temporización y rendimiento

```bash
# Full TCP SYN scan with optimized timing
nmap -sS -p- --min-rate 5000 --max-retries 2 -T4 -iL live_hosts.txt -oA full_tcp_scan

# Top 1000 UDP ports with version detection
nmap -sU --top-ports 1000 --version-intensity 0 -T4 -iL live_hosts.txt -oA udp_scan

# Specific port ranges for targeted assessment
nmap -sS -p 1-1024,3306,5432,6379,8080-8090,9200,27017 -iL live_hosts.txt -oA targeted_ports
```

### Paso 3: Detección de versiones de servicios y fingerprinting de SO

```bash
# Aggressive service detection with version intensity
nmap -sV --version-intensity 5 -sC -O --osscan-guess -p <open_ports> -iL live_hosts.txt -oA service_enum

# Specific service probing for ambiguous ports
nmap -sV --version-all -p 8443 --script ssl-cert,http-title,http-server-header <target> -oN service_detail.txt
```

### Paso 4: Escaneo de vulnerabilidades con NSE

```bash
# Run vulnerability detection scripts
nmap --script vuln -p <open_ports> -iL live_hosts.txt -oA vuln_scan

# Target specific vulnerabilities
nmap --script smb-vuln-ms17-010,smb-vuln-ms08-067 -p 445 -iL live_hosts.txt -oA smb_vulns
nmap --script ssl-heartbleed,ssl-poodle,ssl-ccs-injection -p 443,8443 -iL live_hosts.txt -oA ssl_vulns

# Brute force default credentials on discovered services
nmap --script http-default-accounts,ftp-anon,ssh-auth-methods -p 21,22,80,8080 -iL live_hosts.txt -oA default_creds
```

### Paso 5: Técnicas de evasión de firewall

```bash
# Fragment packets to evade simple packet inspection
nmap -sS -f --mtu 24 -p 80,443 <target> -oN fragmented_scan.txt

# Use decoy addresses to obscure scan origin
nmap -sS -D RND:10 -p 80,443 <target> -oN decoy_scan.txt

# Spoof source port as DNS (53) to bypass poorly configured firewalls
nmap -sS --source-port 53 -p 1-1024 <target> -oN spoofed_port_scan.txt

# Idle scan using a zombie host (completely stealthy)
nmap -sI <zombie_host> -p 80,443,445 <target> -oN idle_scan.txt

# Slow scan to evade IDS rate-based detection
nmap -sS -T1 --max-rate 10 -p 1-1024 <target> -oA stealth_scan
```

### Paso 6: Análisis de salida y generación de informes

```bash
# Convert XML output to HTML report
xsltproc full_tcp_scan.xml -o scan_report.html

# Extract open ports per host from grepable output
grep "Ports:" full_tcp_scan.gnmap | awk -F'Ports: ' '{print $1 $2}' > open_ports_summary.txt

# Parse XML with nmap-parse-output for structured data
nmap-parse-output full_tcp_scan.xml hosts-to-port 445

# Import into Metasploit database
msfconsole -q -x "db_import full_tcp_scan.xml; hosts; services; exit"

# Generate CSV for vulnerability management tools
nmap-parse-output full_tcp_scan.xml csv > scan_results.csv
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Escaneo SYN (-sS)** | Escaneo TCP semiabierto que envía paquetes SYN y analiza respuestas sin completar el saludo de tres vías, lo que lo hace más rápido y sigiloso que los escaneos connect |
| **NSE (Motor de Scripts de Nmap)** | Framework de scripting basado en Lua integrado en Nmap que permite detección de vulnerabilidades, fuerza bruta, descubrimiento de servicios y automatización personalizada |
| **Plantillas de temporización (-T0 a -T5)** | Perfiles predefinidos de velocidad de escaneo que van desde Paranoid (T0) hasta Insane (T5), controlando el paralelismo de sondas, tiempos de espera y retrasos entre sondas |
| **Escaneo inactivo (-sI)** | Técnica avanzada de escaneo que usa la secuencia de IP ID de un host zombi para escanear puertos de un objetivo sin enviar paquetes desde la propia IP del escáner |
| **Intensidad de versión** | Controla cuántas sondas envía Nmap para determinar versiones de servicios, desde 0 (ligera) hasta 9 (todas las sondas), equilibrando velocidad frente a precisión |
| **Salida grepable (-oG)** | Formato heredado de salida de Nmap diseñado para facilitar el análisis con grep, awk y sed en scripts de revisión de resultados |

## Herramientas y sistemas

- **Nmap 7.90+**: Motor principal de escaneo con scripts NSE, detección de SO, sondeo de versiones y múltiples formatos de salida
- **nmap-parse-output**: Herramienta comunitaria para analizar salidas XML de Nmap en formatos estructurados (CSV, JSON, listas de hosts)
- **Ndiff**: Utilidad de Nmap para comparar dos resultados de escaneo e identificar cambios en el estado de la red a lo largo del tiempo
- **Zenmap**: Interfaz gráfica oficial de Nmap que proporciona mapeo visual de topología de red y gestión de perfiles de escaneo
- **Metasploit Framework**: Importa salida XML de Nmap para la correlación directa de resultados con módulos de explotación

## Escenarios comunes

### Escenario: Descubrimiento de activos de red empresarial y línea base de vulnerabilidades

**Contexto**: Un equipo de seguridad necesita establecer una línea base de vulnerabilidades para una red corporativa que abarca 10.0.0.0/8 con aproximadamente 5.000 hosts activos. El escaneo debe completarse dentro de una ventana de mantenimiento de fin de semana con mínima interrupción de la red.

**Enfoque**:
1. Ejecutar descubrimiento de hosts por capas usando ARP (subredes locales), TCP SYN (puertos 22,80,443,445,3389) y sondas ICMP echo en todas las subredes /24
2. Realizar un escaneo TCP SYN completo sobre los hosts descubiertos usando `--min-rate 5000` y `-T4` para finalizar dentro de la ventana
3. Ejecutar detección de versiones de servicios y scripts NSE por defecto en todos los puertos abiertos
4. Ejecutar scripts de vulnerabilidades NSE específicos para servicios críticos (SMB, SSL/TLS, HTTP)
5. Analizar la salida XML para generar informes CSV por subred e importarlos en la plataforma de gestión de vulnerabilidades
6. Programar comparaciones con Ndiff frente a escaneos futuros para rastrear el progreso de remediación

**Errores frecuentes**:
- Configurar `--min-rate` demasiado alto en segmentos de red congestionados provocando pérdida de paquetes y falsos negativos
- Ejecutar temporización `-T5` (Insane) en redes de producción, pudiendo saturar dispositivos de red antiguos
- Olvidar escanear puertos UDP, omitiendo servicios críticos como SNMP (161), DNS (53) y TFTP (69)
- No guardar la salida en formato XML (`-oX` o `-oA`), perdiendo datos estructurados para la integración con herramientas posteriores

## Formato de salida

```
## Nmap Scan Summary

**Scan Profile**: Full TCP + Top 200 UDP + Service Enumeration
**Target Range**: 10.10.0.0/16
**Hosts Discovered**: 347 live hosts
**Scan Duration**: 2h 14m

### Critical Findings

| Host | Port | Service | Version | Vulnerability |
|------|------|---------|---------|---------------|
| 10.10.5.23 | 445/tcp | SMB | Windows Server 2012 R2 | MS17-010 (EternalBlue) |
| 10.10.8.100 | 443/tcp | Apache httpd | 2.4.29 | CVE-2021-41773 (Path Traversal) |
| 10.10.12.5 | 3306/tcp | MySQL | 5.6.24 | CVE-2016-6662 (RCE) |
| 10.10.3.77 | 161/udp | SNMP | v2c | Public community string |

### Recommendations
1. Patch MS17-010 on 10.10.5.23 immediately -- Critical RCE vulnerability
2. Upgrade Apache httpd to 2.4.58+ on 10.10.8.100
3. Upgrade MySQL to 8.0.x on 10.10.12.5 and restrict bind address
4. Change SNMP community strings from "public" on 10.10.3.77
```