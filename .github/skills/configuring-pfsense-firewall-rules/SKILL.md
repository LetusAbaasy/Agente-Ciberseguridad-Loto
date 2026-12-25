---
name: configurando-reglas-de-firewall-pfsense
description: 'Configura reglas de firewall pfSense, políticas NAT, túneles IPsec/OpenVPN,
  y control de tráfico para segmentar redes y controlar el tráfico entre zonas como DMZ,
  interna, invitados e IoT. Utiliza cuando despliegues un firewall perimetral o interno
  pfSense, configures redirecciones NAT, configure túneles VPN sitio a sitio o de acceso remoto,
  o aplique políticas QoS/gestión de ancho de banda.

  '
domain: cybersecurity
subdomain: network-security
tags:
- network-security
- pfsense
- firewall
- nat
- network-segmentation
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1071.001
- T1095
- T1572
- T1571
- T1041
---
# Configuración de Reglas de Firewall pfSense

## Cuándo Usar

- Despliegue un firewall perimetral o interno para segmentar y proteger zonas de red (DMZ, interna, invitados, IoT)
- Creación de reglas de control de acceso granular para restringir tráfico entre VLANs y segmentos de red
- Configuración de reglas NAT para redirección de puertos hacia servicios internos expuestos a internet
- Configuración de túneles VPN sitio a sitio o de acceso remoto usando IPsec o OpenVPN
- Implementación de control de tráfico y gestión de ancho de banda para requisitos de calidad de servicio

**No usar** como sustituto de firewalls basados en host en sistemas individuales, para inspección profunda de paquetes SSL/TLS sin aceleración de hardware dedicada, o como única medida de seguridad sin controles complementarios IDS/IPS.

## Requisitos Previos

- pfSense 2.7+ instalado en hardware dedicado o máquina virtual con al menos dos interfaces de red
- Acceso al WebConfigurator de pfSense (por defecto: https://192.168.1.1)
- Diagrama de topología de red mostrando todas las interfaces, VLANs y flujo deseado de tráfico
- Configuración planificada de DNS y DHCP para cada zona de red
- Conocimiento de TCP/IP, NAT y conceptos de firewall con estado

## Flujo de Trabajo

### Paso 1: Configurar Interfaces de Red y VLANs

Accede al WebConfigurator de pfSense y define interfaces:

```
Navigate: Interfaces > Assignments

WAN Interface (igb0):
  - Type: DHCP or Static IP from ISP
  - Block private networks: Enabled
  - Block bogon networks: Enabled

LAN Interface (igb1):
  - IPv4: 10.10.1.1/24
  - Description: CORPORATE_LAN

Create VLANs:
  Navigate: Interfaces > VLANs > Add
  - VLAN 10 on igb1: DMZ (10.10.10.1/24)
  - VLAN 20 on igb1: SERVERS (10.10.20.1/24)
  - VLAN 30 on igb1: GUEST (10.10.30.1/24)
  - VLAN 40 on igb1: IOT (10.10.40.1/24)

Assign VLANs:
  Navigate: Interfaces > Assignments > Add each VLAN
  Enable each interface and assign the gateway IP
```

### Paso 2: Configurar DHCP y DNS para Cada Zona

```
Navigate: Services > DHCP Server

CORPORATE_LAN (10.10.1.0/24):
  Range: 10.10.1.100 - 10.10.1.200
  DNS: 10.10.20.10 (internal DNS server)
  Gateway: 10.10.1.1

DMZ (10.10.10.0/24):
  Range: 10.10.10.100 - 10.10.10.200
  DNS: 10.10.20.10
  Gateway: 10.10.10.1

GUEST (10.10.30.0/24):
  Range: 10.10.30.100 - 10.10.30.200
  DNS: 1.1.1.1, 8.8.8.8 (public DNS only)
  Gateway: 10.10.30.1

Navigate: Services > DNS Resolver
  Enable DNS Resolver on all interfaces except GUEST
  Enable DNSSEC
  Configure forwarding to upstream DNS servers
```

### Paso 3: Crear Alias de Reglas de Firewall

```
Navigate: Firewall > Aliases

RFC1918_Networks:
  Type: Network
  Values: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16

WebPorts:
  Type: Port
  Values: 80, 443

ManagementPorts:
  Type: Port
  Values: 22, 3389, 5900

CriticalServers:
  Type: Host
  Values: 10.10.20.10, 10.10.20.11, 10.10.20.12

BlockedCountries:
  Type: URL Table
  URL: https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone
  Update: 24 hours
```

### Paso 4: Implementar Reglas de Firewall por Zona

```
Navigate: Firewall > Rules

=== WAN Rules ===
# Block all inbound by default (implicit deny)
# Allow established/related traffic (automatic in pfSense stateful mode)

# Allow inbound to DMZ web server (via NAT)
Action: Pass | Interface: WAN | Protocol: TCP
Source: any | Destination: WAN Address | Port: 80, 443
Description: Allow HTTP/HTTPS to DMZ web server

=== LAN Rules ===
# Allow LAN to access internal servers
Action: Pass | Interface: LAN | Protocol: TCP
Source: LAN net | Destination: SERVERS net | Port: WebPorts, 3306, 5432
Description: Allow LAN to internal web and database servers

# Allow LAN to internet
Action: Pass | Interface: LAN | Protocol: any
Source: LAN net | Destination: ! RFC1918_Networks
Description: Allow LAN to internet (block inter-VLAN via RFC1918 exclusion)

# Block LAN to IoT (explicit deny before implicit allow)
Action: Block | Interface: LAN | Protocol: any
Source: LAN net | Destination: IOT net
Description: Block direct LAN to IoT communication

=== DMZ Rules ===
# Allow DMZ web servers to query internal DNS
Action: Pass | Interface: DMZ | Protocol: TCP/UDP
Source: DMZ net | Destination: 10.10.20.10 | Port: 53
Description: Allow DMZ DNS queries to internal resolver

# Allow DMZ to internet for updates only
Action: Pass | Interface: DMZ | Protocol: TCP
Source: DMZ net | Destination: any | Port: 80, 443
Description: Allow DMZ outbound HTTP/HTTPS for updates

# Block all other DMZ traffic
Action: Block | Interface: DMZ | Protocol: any
Source: DMZ net | Destination: any
Description: Default deny for DMZ

=== GUEST Rules ===
# Allow guest to internet only (DNS and web)
Action: Pass | Interface: GUEST | Protocol: TCP/UDP
Source: GUEST net | Destination: ! RFC1918_Networks | Port: 53, 80, 443
Description: Allow guest internet access only

# Block all guest to internal
Action: Block | Interface: GUEST | Protocol: any
Source: GUEST net | Destination: RFC1918_Networks
Description: Block guest access to all internal networks

=== IOT Rules ===
# Allow IoT to specific cloud endpoints
Action: Pass | Interface: IOT | Protocol: TCP
Source: IOT net | Destination: ! RFC1918_Networks | Port: 443, 8883
Description: Allow IoT HTTPS and MQTT to cloud

# Block IoT inter-device communication
Action: Block | Interface: IOT | Protocol: any
Source: IOT net | Destination: IOT net
Description: Prevent IoT lateral movement

# Block IoT to all internal networks
Action: Block | Interface: IOT | Protocol: any
Source: IOT net | Destination: RFC1918_Networks
Description: Block IoT access to internal
```

### Paso 5: Configurar Reglas NAT

```
Navigate: Firewall > NAT > Port Forward

# Web server in DMZ
Interface: WAN | Protocol: TCP
Destination: WAN address | Port: 443
Redirect target IP: 10.10.10.50 | Port: 443
NAT Reflection: Enable
Description: HTTPS to DMZ web server

# SSH jump host (non-standard port)
Interface: WAN | Protocol: TCP
Destination: WAN address | Port: 2222
Redirect target IP: 10.10.20.11 | Port: 22
Description: SSH to internal jump host via port 2222

Navigate: Firewall > NAT > Outbound
Mode: Hybrid Outbound NAT
# Add rule for DMZ servers to use a dedicated public IP
Interface: WAN | Source: 10.10.10.0/24
Translation Address: <dedicated_public_ip>
Description: DMZ outbound NAT via dedicated IP
```

### Paso 6: Habilitar Registro y Monitoreo

```
Navigate: Status > System Logs > Settings
  Remote Logging: Enable
  Remote log servers: 10.10.20.15:514 (Syslog/SIEM)
  Log firewall default blocks: Enabled

Navigate: Firewall > Rules
  Enable logging on critical rules:
  - All BLOCK rules
  - WAN inbound PASS rules
  - Inter-VLAN PASS rules

Navigate: Diagnostics > pfTop
  Monitor real-time connection states and bandwidth usage

Install pfBlockerNG package:
  Navigate: System > Package Manager > Available Packages
  Install pfBlockerNG-devel
  Configure IP blocklists (Spamhaus DROP, Emerging Threats)
  Configure DNSBL for malware domain blocking
```

### Paso 7: Hacer Copia de Seguridad y Probar la Configuración

```bash
# Export configuration backup
Navigate: Diagnostics > Backup & Restore
Download XML configuration file

# Test rules from each zone
# From LAN:
curl -I https://10.10.20.10  # Should succeed (LAN to SERVERS)
curl -I https://10.10.40.5   # Should fail (LAN to IOT blocked)

# From GUEST:
curl -I https://www.google.com  # Should succeed (internet)
curl -I https://10.10.20.10     # Should fail (guest to internal blocked)

# From DMZ:
nslookup google.com 10.10.20.10  # Should succeed (DNS allowed)
ssh 10.10.1.50                    # Should fail (DMZ to LAN blocked)

# Verify logging
Navigate: Status > System Logs > Firewall
Check that blocked and passed traffic is logging correctly

# Schedule automated config backups
Navigate: Diagnostics > AutoConfigBackup
Enable automatic backups to Netgate cloud or local storage
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Firewall con Estado** | Firewall que rastrea el estado de las conexiones de red y permite automáticamente el tráfico de retorno para sesiones establecidas sin reglas explícitas |
| **Alias** | Grupo nombrado de direcciones IP, redes o puertos en pfSense que simplifica la gestión de reglas e mejora la legibilidad |
| **NAT (Traducción de Direcciones de Red)** | Traducción de direcciones IP entre redes internas y externas, incluyendo redirección de puertos para acceso entrante a servicios internos |
| **Reglas Flotantes** | Reglas de pfSense que se aplican simultáneamente en múltiples interfaces, procesadas antes de las reglas por interfaz individual |
| **pfBlockerNG** | Paquete de pfSense que integra listas de bloqueo de reputación IP y DNS basado en amenazas para bloqueo automático de amenazas |
| **Orden de Procesamiento de Reglas** | pfSense evalúa las reglas de arriba hacia abajo dentro de cada pestaña de interfaz; la primera coincidencia gana, y el tráfico no coincidente se bloquea por defecto |

## Herramientas y Sistemas

- **pfSense 2.7+**: Plataforma de firewall y router de código abierto basada en FreeBSD con gestión web y ecosistema amplio de paquetes
- **pfBlockerNG**: Paquete de listas de bloqueo IP y DNS para integración automática de inteligencia de amenazas
- **Paquetes Snort/Suricata**: Integración de IDS/IPS disponible como paquetes de pfSense para inspección en línea del tráfico
- **OpenVPN/IPsec**: Implementaciones nativas de VPN para conectividad sitio a sitio y acceso remoto
- **Netgate AutoConfigBackup**: Servicio basado en la nube para copias de seguridad de configuración de pfSense, recuperación ante desastres

## Escenarios Comunes

### Escenario: Segmentación de una Red Pequeña con pfSense

**Contexto**: Una clínica médica necesita segmentar su red para cumplir con los requisitos HIPAA. Tienen una sola conexión a internet, un servidor de registros electrónicos (EHR), estaciones de trabajo del personal, una red WiFi invitados y dispositivos IoT médicos (monitores vitales, equipos de imagen). Restricciones presupuestarias requieren una solución de código abierto.

**Enfoque**:
1. Despliega pfSense en un dispositivo Netgate 4100 con cuatro interfaces físicas (WAN, LAN, DMZ, MGMT)
2. Crea VLANs para personal (VLAN 10), servidores EHR (VLAN 20), WiFi invitados (VLAN 30) y dispositivos médicos (VLAN 40)
3. Configura reglas estrictas: la VLAN del personal puede acceder a los servidores EHR solo por HTTPS; los dispositivos médicos pueden comunicarse solo con el servidor EHR en puertos específicos; WiFi invitados obtiene acceso solo a internet sin ruteo interno
4. Habilita pfBlockerNG con feeds de amenazas específicas para salud y bloqueo de dominios maliciosos
5. Configura NAT saliente para prevenir la fuga de direcciones IP internas hacia internet
6. Habilita registro exhaustivo y envía todos los registros de firewall a un SIEM mediante syslog
7. Establece copias de seguridad automáticas de configuración y documenta el conjunto de reglas para cumplimiento auditivo

**Errores Comunes**:
- Crear reglas demasiado permisivas ("permitir cualquier cualquier") en lugar de reglas específicas por puertos
- Olvidar el orden de procesamiento de reglas — colocando una regla PASS amplia encima de una regla BLOCK específica
- No habilitar registro en reglas críticas, haciendo imposible la investigación de incidentes
- Permitir acceso a internet sin restricciones para dispositivos IoT, creando posibles rutas de exfiltración de datos

## Formato de Salida

```
## pfSense Firewall Configuration Report

**Device**: pfSense 2.7.2 on Netgate 4100
**Interfaces**: WAN (igb0), LAN (igb1), DMZ (igb2), MGMT (igb3)
**VLANs**: 4 configured (Staff, Servers, Guest, IoT)
**Total Rules**: 28 active rules across all interfaces

### Rule Summary by Interface

| Interface | Pass Rules | Block Rules | Logging Enabled |
|-----------|-----------|-------------|-----------------|
| WAN | 2 | 1 (default) | Yes |
| LAN | 4 | 2 | Yes (blocks) |
| DMZ | 3 | 1 (default) | Yes |
| GUEST | 1 | 2 | Yes |
| IOT | 1 | 3 | Yes |

### Security Controls
- pfBlockerNG: 12 IP blocklists + DNSBL enabled
- Snort IDS: Running on WAN and LAN interfaces
- VPN: OpenVPN remote access configured with MFA
- Logging: All traffic forwarded to SIEM (10.10.20.15)
```