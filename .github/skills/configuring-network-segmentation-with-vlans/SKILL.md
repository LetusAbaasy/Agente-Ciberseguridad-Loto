---
name: configuración-de-segmentación-red-con-vlans
description: 'Diseña e implementa segmentación de red basada en VLAN (802.1Q) en conmutadores gestionados para aislar zonas como corporativas, servidores, DMZ, invitados y IoT, y limitar los caminos de movimiento lateral. Utilice cuando se deba segmentar una red empresarial en zonas de seguridad aisladas, cumplir requisitos de conformidad (PCI-DSS, HIPAA, SOC 2) para aislamiento de redes, o reducir el alcance de un incidente de seguridad.

'
domain: ciberseguridad
subdomain: seguridad-red
tags:
- seguridad-red
- vlan
- segmentación-red
- seguridad-conmutador
- 802.1q
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1046
- T1040
- T1557.002
- T1021
- T1018
---
# Configuración de Segmentación Red con VLANs

## Cuándo Usar

- Segmentar una red empresarial en zonas de seguridad aisladas (corporativas, servidores, DMZ, invitados, IoT)
- Cumplir requisitos de conformidad (PCI-DSS, HIPAA, SOC 2) que exigen aislamiento de redes para datos sensibles
- Reducir el alcance de incidentes de seguridad al prevenir movimiento lateral entre segmentos de red
- Aislar dispositivos de alto riesgo (IoT, BYOD, sistemas legados) de la infraestructura crítica
- Implementar defensa en profundidad combinando VLANs con reglas de firewall y listas de control de acceso

**No usar** VLANs como único control de seguridad sin filtrado de capa 3, para aislar redes que requieran aislamiento total (air-gapping), o sin endurecer adecuadamente los conmutadores contra ataques de salto de VLAN.

## Requisitos Previos

- Conmutadores gestionados que soporten troncalización 802.1Q (Cisco Catalyst, HP Aruba, Juniper EX, etc.)
- Conmutador de capa 3 o firewall para encaminamiento inter-VLAN y control de acceso
- Documento de diseño de red especificando asignaciones de VLAN, subredes IP y requisitos de flujo de tráfico
- Acceso por consola o SSH a los conmutadores en modo de configuración privilegiado
- Conocimiento de troncalización 802.1Q, STP e inter-VLAN routing

## Flujo de Trabajo

### Paso 1: Diseñar la Arquitectura de VLANs

```
# Define VLANs based on security zones and function

VLAN Plan:
  VLAN 10  - CORPORATE    (10.10.10.0/24)  - Employee workstations
  VLAN 20  - SERVERS      (10.10.20.0/24)  - Internal servers
  VLAN 30  - DMZ          (10.10.30.0/24)  - Internet-facing servers
  VLAN 40  - GUEST        (10.10.40.0/24)  - Guest WiFi
  VLAN 50  - IOT          (10.10.50.0/24)  - IoT/OT devices
  VLAN 60  - VOIP         (10.10.60.0/24)  - VoIP phones
  VLAN 100 - MANAGEMENT   (10.10.100.0/24) - Switch/AP management
  VLAN 999 - QUARANTINE   (10.10.99.0/24)  - Isolated/compromised hosts
  VLAN 998 - NATIVE_UNUSED                  - Native VLAN (no traffic)

# Traffic flow matrix:
# CORPORATE -> SERVERS: Allowed (specific ports)
# CORPORATE -> DMZ: Allowed (HTTP/HTTPS only)
# CORPORATE -> GUEST: Denied
# CORPORATE -> IOT: Denied
# GUEST -> Any Internal: Denied
# IOT -> SERVERS: Allowed (specific ports to specific hosts only)
# DMZ -> SERVERS: Allowed (database ports only)
# MANAGEMENT -> All: Allowed (from management stations only)
```

### Paso 2: Configurar VLANs en Conmutador Cisco Catalyst

```
! Enter configuration mode
enable
configure terminal

! Create VLANs
vlan 10
  name CORPORATE
  exit
vlan 20
  name SERVERS
  exit
vlan 30
  name DMZ
  exit
vlan 40
  name GUEST
  exit
vlan 50
  name IOT
  exit
vlan 60
  name VOIP
  exit
vlan 100
  name MANAGEMENT
  exit
vlan 998
  name NATIVE_UNUSED
  exit
vlan 999
  name QUARANTINE
  exit

! Configure access ports for workstations (VLAN 10)
interface range GigabitEthernet1/0/1-24
  switchport mode access
  switchport access vlan 10
  switchport nonegotiate
  spanning-tree portfast
  spanning-tree bpduguard enable
  no shutdown
  exit

! Configure access ports for servers (VLAN 20)
interface range GigabitEthernet1/0/25-36
  switchport mode access
  switchport access vlan 20
  switchport nonegotiate
  spanning-tree portfast
  spanning-tree bpduguard enable
  no shutdown
  exit

! Configure trunk ports to other switches
interface GigabitEthernet1/0/48
  switchport mode trunk
  switchport trunk encapsulation dot1q
  switchport trunk native vlan 998
  switchport trunk allowed vlan 10,20,30,40,50,60,100
  switchport nonegotiate
  no shutdown
  exit

! Configure trunk to firewall/router
interface GigabitEthernet1/0/47
  switchport mode trunk
  switchport trunk encapsulation dot1q
  switchport trunk native vlan 998
  switchport trunk allowed vlan 10,20,30,40,50,60,100
  switchport nonegotiate
  no shutdown
  exit

! Shutdown unused ports
interface range GigabitEthernet1/0/37-46
  shutdown
  switchport mode access
  switchport access vlan 999
  exit
```

### Paso 3: Endurecer el Conmutador contra Saltos de VLAN

```
! Disable DTP on all ports (prevents switch spoofing)
interface range GigabitEthernet1/0/1-46
  switchport nonegotiate
  exit

! Set native VLAN to unused VLAN on all trunks
interface range GigabitEthernet1/0/47-48
  switchport trunk native vlan 998
  exit

! Enable DHCP Snooping
ip dhcp snooping
ip dhcp snooping vlan 10,20,30,40,50,60
interface GigabitEthernet1/0/47
  ip dhcp snooping trust
  exit

! Enable Dynamic ARP Inspection
ip arp inspection vlan 10,20,30,40,50,60
interface GigabitEthernet1/0/47
  ip arp inspection trust
  exit

! Enable IP Source Guard (prevents IP spoofing)
interface range GigabitEthernet1/0/1-36
  ip verify source
  exit

! Enable Port Security
interface range GigabitEthernet1/0/1-24
  switchport port-security
  switchport port-security maximum 2
  switchport port-security violation restrict
  switchport port-security aging time 60
  exit

! Set VTP to transparent mode (prevents VTP attacks)
vtp mode transparent

! Enable BPDU Guard globally
spanning-tree portfast bpduguard default

! Enable Storm Control
interface range GigabitEthernet1/0/1-36
  storm-control broadcast level 10
  storm-control multicast level 10
  storm-control action shutdown
  exit
```

### Paso 4: Configurar Encaminamiento Inter-VLAN con ACLs

```
! On the Layer 3 switch or firewall, configure SVIs
interface Vlan10
  ip address 10.10.10.1 255.255.255.0
  no shutdown
  exit
interface Vlan20
  ip address 10.10.20.1 255.255.255.0
  no shutdown
  exit
interface Vlan30
  ip address 10.10.30.1 255.255.255.0
  no shutdown
  exit
interface Vlan40
  ip address 10.10.40.1 255.255.255.0
  no shutdown
  exit
interface Vlan50
  ip address 10.10.50.1 255.255.255.0
  no shutdown
  exit

! ACL: Corporate to Servers (allow specific services)
ip access-list extended CORP-TO-SERVERS
  permit tcp 10.10.10.0 0.0.0.255 10.10.20.0 0.0.0.255 eq 80
  permit tcp 10.10.10.0 0.0.0.255 10.10.20.0 0.0.0.255 eq 443
  permit tcp 10.10.10.0 0.0.0.255 10.10.20.0 0.0.0.255 eq 445
  permit udp 10.10.10.0 0.0.0.255 10.10.20.0 0.0.0.255 eq 53
  permit icmp 10.10.10.0 0.0.0.255 10.10.20.0 0.0.0.255 echo
  deny ip any any log
  exit

! ACL: Guest to Internet only (deny all internal)
ip access-list extended GUEST-OUTBOUND
  deny ip 10.10.40.0 0.0.0.255 10.0.0.0 0.255.255.255
  deny ip 10.10.40.0 0.0.0.255 172.16.0.0 0.15.255.255
  deny ip 10.10.40.0 0.0.0.255 192.168.0.0 0.0.255.255
  permit tcp 10.10.40.0 0.0.0.255 any eq 80
  permit tcp 10.10.40.0 0.0.0.255 any eq 443
  permit udp 10.10.40.0 0.0.0.255 any eq 53
  deny ip any any log
  exit

! ACL: IoT limited access
ip access-list extended IOT-OUTBOUND
  permit tcp 10.10.50.0 0.0.0.255 host 10.10.20.10 eq 443
  permit tcp 10.10.50.0 0.0.0.255 any eq 443
  permit udp 10.10.50.0 0.0.0.255 host 10.10.20.1 eq 53
  deny ip 10.10.50.0 0.0.0.255 10.10.50.0 0.0.0.255 log
  deny ip any any log
  exit

! Apply ACLs to VLAN interfaces
interface Vlan10
  ip access-group CORP-TO-SERVERS out
  exit
interface Vlan40
  ip access-group GUEST-OUTBOUND in
  exit
interface Vlan50
  ip access-group IOT-OUTBOUND in
  exit
```

### Paso 5: Configurar DHCP y DNS por VLAN

```
! DHCP pools for each VLAN
ip dhcp pool CORPORATE
  network 10.10.10.0 255.255.255.0
  default-router 10.10.10.1
  dns-server 10.10.20.10
  domain-name corp.example.com
  lease 1
  exit

ip dhcp pool GUEST
  network 10.10.40.0 255.255.255.0
  default-router 10.10.40.1
  dns-server 1.1.1.1 8.8.8.8
  lease 0 4
  exit

ip dhcp pool IOT
  network 10.10.50.0 255.255.255.0
  default-router 10.10.50.1
  dns-server 10.10.20.10
  lease 7
  exit

! Exclude gateway and server IPs from DHCP pools
ip dhcp excluded-address 10.10.10.1 10.10.10.10
ip dhcp excluded-address 10.10.40.1 10.10.40.10
ip dhcp excluded-address 10.10.50.1 10.10.50.10
```

### Paso 6: Verificar y Probar la Segmentación

```bash
# From a workstation on VLAN 10 (Corporate):
# Should succeed:
ping 10.10.20.10          # Server access
curl https://10.10.20.10  # HTTPS to server

# Should fail:
ping 10.10.40.100         # Guest VLAN - should be blocked
ping 10.10.50.100         # IoT VLAN - should be blocked

# From a device on VLAN 40 (Guest):
# Should succeed:
ping 8.8.8.8              # Internet access
curl https://www.google.com

# Should fail:
ping 10.10.10.1           # Corporate gateway - blocked
ping 10.10.20.10          # Server - blocked

# Verify switch configuration
show vlan brief
show interfaces trunk
show ip arp inspection statistics
show ip dhcp snooping binding
show port-security
show ip access-lists

# Run VLAN hopping tests (from authorized pentest)
# These should all fail if hardening is correct:
# 1. DTP negotiation - should fail (nonegotiate)
# 2. Double tagging - should fail (native VLAN 998)
# 3. ARP spoofing - should fail (DAI enabled)
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **VLAN (Virtual LAN)** | Partición lógica de red en capa 2 que agrupa puertos del conmutador en dominios de broadcast aislados, independientemente de su ubicación física |
| **Troncalización 802.1Q** | Estándar IEEE para etiquetado de VLAN que añade un encabezado de 4 bytes a los marcos Ethernet, identificando qué VLAN pertenece el marco en troncales |
| **Encaminamiento Inter-VLAN** | Encaminamiento de capa 3 del tráfico entre VLANs usando un router, conmutador de capa 3 o firewall con listas de control de acceso |
| **VLAN Nativo** | VLAN asignada a marcos no etiquetados en puertos troncales; debe establecerse en una VLAN no utilizada para prevenir ataques de salto de VLAN |
| **DHCP Snooping** | Función del conmutador que valida mensajes DHCP y construye una tabla de vinculación IP-MAC-puerto, previniendo servidores DHCP fraudulentos |
| **Seguridad de Puerto** | Función del conmutador que limita el número de direcciones MAC por puerto y toma acción (apagado, restricción) cuando se viola |

## Herramientas y Sistemas

- **Cisco Catalyst/Nexus**: Conmutadores empresariales con soporte completo para VLAN, troncalización y características de seguridad
- **HP Aruba CX**: Conmutadores empresariales con gestión mediante API REST y capacidades de segmentación de VLAN
- **pfSense/OPNsense**: Firewalls de código abierto para encaminamiento inter-VLAN con control de acceso estatal
- **NetBox**: Herramienta de código abierto IPAM y DCIM para documentar asignaciones de VLAN, direccionamiento IP y topología de red
- **Nmap**: Escáner de redes para verificar la efectividad de la segmentación probando accesibilidad entre límites de VLAN

## Escenarios Comunes

### Escenario: Implementación de Segmentación Red PCI-DSS Compatible para Retail

**Contexto**: Una cadena minorista debe aislar sus sistemas de procesamiento de tarjetas de pago del resto de la red corporativa para cumplir con los requisitos PCI-DSS. La red actual es plana y contiene terminales POS, estaciones de trabajo de empleados, servidores de inventario y WiFi invitado en una sola VLAN. El entorno utiliza conmutadores Cisco Catalyst 9300.

**Enfoque**:
1. Diseñar arquitectura de VLAN: terminales POS en VLAN 50 (CDE), corporativo en VLAN 10, servidores en VLAN 20, invitados en VLAN 40
2. Crear VLANs en todos los conmutadores de acceso y configurar puertos de acceso por función
3. Configurar troncales entre conmutadores con listas explícitas de VLANs permitidas (sin "todas" las troncales)
4. Establecer VLAN nativa como 998 (no utilizada) en todas las troncales y deshabilitar DTP en todos los puertos
5. Configurar ACLs en el conmutador de capa 3: la VLAN CDE solo puede alcanzar la IP del procesador de pagos en puerto 443; ningún otro tráfico inter-VLAN hacia o desde CDE
6. Habilitar DHCP snooping, DAI y seguridad de puerto en todos los puertos de acceso
7. Verificar segmentación con pruebas de penetración desde cada VLAN, confirmando que CDE está completamente aislado

**Errores Comunes**:
- Dejar DTP habilitado en puertos de acceso, permitiendo saltos de VLAN para acceder al CDE
- Usar VLAN 1 como VLAN nativa, facilitando ataques de doble etiquetado
- No restringir las VLANs permitidas en troncales, transportando todas las VLANs incluyendo CDE a conmutadores no esenciales
- Crear ACLs que permitan "cualquier" origen acceder a servidores CDE en lugar de IPs específicas de terminales POS

## Formato de Salida

```
## Network Segmentation Implementation Report

**Network**: Retail Store #42
**Switch Platform**: Cisco Catalyst 9300
**VLANs Configured**: 8

### VLAN Summary

| VLAN ID | Name | Subnet | Ports | Purpose |
|---------|------|--------|-------|---------|
| 10 | CORPORATE | 10.10.10.0/24 | Gi1/0/1-24 | Employee workstations |
| 20 | SERVERS | 10.10.20.0/24 | Gi1/0/25-36 | Internal servers |
| 30 | DMZ | 10.10.30.0/24 | Gi2/0/1-4 | Internet-facing |
| 40 | GUEST | 10.10.40.0/24 | WiFi AP trunk | Guest WiFi |
| 50 | CDE | 10.10.50.0/24 | Gi2/0/5-12 | POS terminals |
| 100 | MGMT | 10.10.100.0/24 | Gi1/0/48 | Switch management |
| 998 | NATIVE | N/A | Trunks only | Unused native |
| 999 | QUARANTINE | 10.10.99.0/24 | Unused ports | Isolation |

### Security Hardening Status

| Control | Status |
|---------|--------|
| DTP Disabled (nonegotiate) | All ports |
| Native VLAN (998) | All trunks |
| DHCP Snooping | VLANs 10,20,40,50 |
| Dynamic ARP Inspection | VLANs 10,20,40,50 |
| Port Security | Access ports |
| BPDU Guard | Access ports |
| Unused Ports Shutdown | 10 ports in VLAN 999 |
| VTP Transparent Mode | Enabled |
```