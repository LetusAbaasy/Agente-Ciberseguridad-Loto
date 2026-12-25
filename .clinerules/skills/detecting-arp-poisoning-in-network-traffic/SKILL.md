---
name: deteccion-de-envenenamiento-arp-en-trafico-de-red
description: Detecta envenenamiento/suplantación ARP de Capa 2 desplegando ARPWatch, Inspección
  Dinámica de ARP (DAI), análisis de paquetes con Wireshark y scripts personalizados de monitoreo
  en Python que marcan inundaciones de ARP gratuito, cambios en mapeos IP-a-MAC y direcciones IP duplicadas.
  Úsala al investigar sospechas de interceptación man-in-the-middle o secuestro de sesión en un segmento
  de red local, o al construir detección de anomalías de capa 2 para un SOC.
domain: ciberseguridad
subdomain: seguridad-de-redes
tags:
- envenenamiento-arp
- suplantacion-arp
- mitm
- inspeccion-dinamica-arp
- arpwatch
- seguridad-de-redes
- man-in-the-middle
- seguridad-capa-2
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1557.002
- T1557
- T1040
- T1200
---

# Detección de Envenenamiento ARP en el Tráfico de Red

## Descripción General

El envenenamiento ARP (ARP spoofing) es un ataque de Capa 2 donde un adversario envía mensajes ARP falsificados para asociar su dirección MAC con la dirección IP de un host legítimo, habilitando interceptación man-in-the-middle (MitM), secuestro de sesión o denegación de servicio. Dado que ARP no tiene un mecanismo de autenticación integrado, cualquier dispositivo en un dominio de difusión (broadcast) puede falsificar respuestas ARP. La detección requiere monitorear el tráfico ARP en busca de anomalías como inundaciones de ARP gratuito, cambios en el mapeo IP-a-MAC y direcciones IP duplicadas. Esta habilidad cubre el despliegue de múltiples capas de detección, incluidos ARPWatch, Inspección Dinámica de ARP (DAI), análisis basado en Wireshark y herramientas personalizadas de monitoreo en Python.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar envenenamiento ARP en el tráfico de red
- Al crear reglas de detección o consultas de cacería de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos

- Acceso al segmento de red objetivo (dominio de difusión)
- Host Linux para ARPWatch y herramientas personalizadas de monitoreo
- Switches gestionados compatibles con Inspección Dinámica de ARP (Cisco Catalyst, Aruba, Juniper EX)
- Wireshark o tcpdump para captura de paquetes
- DHCP snooping configurado (prerrequisito para DAI)
- Infraestructura de monitoreo de red (SIEM, servidor syslog)

## Conceptos Clave

### Fundamentos del Protocolo ARP

ARP mapea direcciones IP a direcciones MAC en un segmento de red local. El protocolo opera sin estado y sin autenticación:

```
Normal ARP Process:
1. Host A broadcasts: "Who has 10.0.1.1? Tell 10.0.1.100"
2. Router replies: "10.0.1.1 is at AA:BB:CC:DD:EE:01"
3. Host A caches the mapping

ARP Poisoning Attack:
1. Attacker sends unsolicited ARP reply to Host A:
   "10.0.1.1 is at EV:IL:MA:CA:DD:RR" (attacker's MAC)
2. Host A updates cache, sends traffic to attacker
3. Attacker forwards to real gateway (MitM position)
```

### Indicadores de Ataque

| Indicador | Descripción | Severidad |
|-----------|-------------|-----------|
| Oscilación de MAC (flip-flopping) | La misma IP mapeada a diferentes MACs rápidamente | Alta |
| Inundación de ARP gratuito | Respuestas ARP no solicitadas dirigidas a múltiples hosts | Alta |
| Dirección IP duplicada | Dos MACs diferentes reclamando la misma IP | Crítica |
| Volumen ARP inusual | Pico en paquetes ARP por segundo | Media |
| ARP desde origen no DHCP | Reclamos de IP estática desde dispositivos desconocidos | Media |
| Cambio de MAC de puerta de enlace | Cambio en la dirección MAC de la puerta de enlace predeterminada | Crítica |

## Flujo de Trabajo

### Paso 1: Desplegar ARPWatch para Monitoreo Continuo

```bash
# Install ARPWatch
sudo apt-get install -y arpwatch

# Configure ARPWatch
sudo vi /etc/default/arpwatch
# INTERFACES="eth0"
# ARGS="-N -p -i eth0 -f /var/lib/arpwatch/arp.dat"

# Start monitoring
sudo systemctl enable arpwatch
sudo systemctl start arpwatch

# View current ARP database
cat /var/lib/arpwatch/arp.dat

# Monitor logs for changes
tail -f /var/log/syslog | grep arpwatch
```

Tipos de alerta de ARPWatch:
- **new station** - Dirección MAC no vista previamente
- **changed ethernet address** - IP mapeada a una MAC diferente (posible envenenamiento)
- **flip flop** - MAC alternando entre dos direcciones (ataque activo)
- **reused old ethernet address** - Regreso de un mapeo visto previamente

### Paso 2: Configurar Inspección Dinámica de ARP (DAI) en Switches

**Configuración de Cisco Catalyst:**

```
! Enable DHCP snooping (prerequisite for DAI)
ip dhcp snooping
ip dhcp snooping vlan 10,20,30

! Configure trusted ports (uplinks, DHCP servers)
interface GigabitEthernet1/0/1
 description Uplink to Distribution
 ip dhcp snooping trust

interface GigabitEthernet1/0/48
 description DHCP Server
 ip dhcp snooping trust

! Enable Dynamic ARP Inspection
ip arp inspection vlan 10,20,30

! Configure trusted ports for DAI
interface GigabitEthernet1/0/1
 ip arp inspection trust

! Set rate limits to prevent ARP flood DoS
interface range GigabitEthernet1/0/2-47
 ip arp inspection limit rate 15

! Enable additional validation checks
ip arp inspection validate src-mac dst-mac ip

! Configure ARP ACL for static IP devices (servers, printers)
arp access-list STATIC-ARP-ENTRIES
 permit ip host 10.0.10.100 mac host 0011.2233.4455
 permit ip host 10.0.10.101 mac host 0011.2233.4456

ip arp inspection filter STATIC-ARP-ENTRIES vlan 10

! Verify DAI status
show ip arp inspection vlan 10
show ip arp inspection statistics
show ip dhcp snooping binding
```

### Paso 3: Filtros de Detección de Wireshark

```
# Detect gratuitous ARP (sender and target IP are the same)
arp.src.proto_ipv4 == arp.dst.proto_ipv4

# Detect ARP replies (focus on unsolicited)
arp.opcode == 2

# Detect duplicate IP address claims
arp.duplicate-address-detected

# Detect ARP packets from specific attacker MAC
eth.src == ev:il:ma:ca:dd:rr

# Detect ARP storms (high volume)
# Use Statistics > I/O Graphs > Display filter: arp

# Detect gateway impersonation
arp.src.proto_ipv4 == 10.0.1.1 && arp.src.hw_mac != aa:bb:cc:dd:ee:01
```

### Paso 4: Monitor ARP Personalizado en Python

```python
#!/usr/bin/env python3
"""
Real-time ARP poisoning detection using packet capture.
Monitors ARP traffic for spoofing indicators and alerts on anomalies.
"""

import subprocess
import sys
import json
import time
from collections import defaultdict
from datetime import datetime

try:
    from scapy.all import sniff, ARP, Ether, get_if_hwaddr, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class ARPPoisonDetector:
    def __init__(self, interface: str, gateway_ip: str, gateway_mac: str):
        self.interface = interface
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac.lower()
        self.arp_table = {}  # IP -> MAC mapping
        self.arp_history = defaultdict(list)  # IP -> list of (MAC, timestamp)
        self.alerts = []
        self.arp_count = defaultdict(int)  # Source MAC -> count per interval
        self.last_reset = time.time()
        self.arp_rate_threshold = 50  # ARP packets per 10 seconds

    def alert(self, severity: str, message: str, details: dict):
        """Generate alert for detected anomaly."""
        alert_data = {
            'timestamp': datetime.now().isoformat(),
            'severity': severity,
            'message': message,
            'details': details,
        }
        self.alerts.append(alert_data)
        print(f"\n[{severity}] {datetime.now().strftime('%H:%M:%S')} - {message}")
        for key, value in details.items():
            print(f"  {key}: {value}")

    def check_gateway_spoofing(self, src_ip: str, src_mac: str):
        """Check if someone is spoofing the gateway."""
        if src_ip == self.gateway_ip and src_mac != self.gateway_mac:
            self.alert('CRITICAL', 'Gateway ARP Spoofing Detected', {
                'gateway_ip': self.gateway_ip,
                'expected_mac': self.gateway_mac,
                'spoofed_mac': src_mac,
                'action': 'Potential MitM attack on default gateway',
            })
            return True
        return False

    def check_mac_change(self, src_ip: str, src_mac: str):
        """Check if IP-to-MAC mapping has changed."""
        if src_ip in self.arp_table:
            known_mac = self.arp_table[src_ip]
            if known_mac != src_mac:
                self.alert('HIGH', 'ARP Cache Poisoning Attempt', {
                    'ip_address': src_ip,
                    'previous_mac': known_mac,
                    'new_mac': src_mac,
                    'action': 'IP-to-MAC mapping changed unexpectedly',
                })
                return True
        return False

    def check_flip_flop(self, src_ip: str, src_mac: str):
        """Check for MAC address flip-flopping (active attack indicator)."""
        self.arp_history[src_ip].append((src_mac, time.time()))

        # Keep only last 60 seconds of history
        cutoff = time.time() - 60
        self.arp_history[src_ip] = [
            (mac, ts) for mac, ts in self.arp_history[src_ip]
            if ts > cutoff
        ]

        unique_macs = set(mac for mac, ts in self.arp_history[src_ip])
        if len(unique_macs) > 2:
            self.alert('CRITICAL', 'ARP Flip-Flop Detected (Active Attack)', {
                'ip_address': src_ip,
                'mac_addresses': list(unique_macs),
                'changes_in_60s': len(self.arp_history[src_ip]),
            })
            return True
        return False

    def check_arp_rate(self, src_mac: str):
        """Check for ARP flood (DoS or scanning)."""
        self.arp_count[src_mac] += 1

        # Reset counters every 10 seconds
        if time.time() - self.last_reset > 10:
            for mac, count in self.arp_count.items():
                if count > self.arp_rate_threshold:
                    self.alert('MEDIUM', 'ARP Flood Detected', {
                        'source_mac': mac,
                        'arp_packets_10s': count,
                        'threshold': self.arp_rate_threshold,
                    })
            self.arp_count.clear()
            self.last_reset = time.time()

    def process_packet(self, packet):
        """Process captured ARP packet."""
        if not packet.haslayer(ARP):
            return

        arp = packet[ARP]

        # Only process ARP replies (opcode 2) and requests (opcode 1)
        if arp.op not in (1, 2):
            return

        src_ip = arp.psrc
        src_mac = arp.hwsrc.lower()

        # Run detection checks
        self.check_gateway_spoofing(src_ip, src_mac)
        self.check_mac_change(src_ip, src_mac)
        self.check_flip_flop(src_ip, src_mac)
        self.check_arp_rate(src_mac)

        # Update ARP table
        self.arp_table[src_ip] = src_mac

    def start_monitoring(self):
        """Start real-time ARP monitoring."""
        print(f"[*] Starting ARP Poison Detection on {self.interface}")
        print(f"[*] Gateway: {self.gateway_ip} ({self.gateway_mac})")
        print(f"[*] Monitoring... (Ctrl+C to stop)\n")

        if SCAPY_AVAILABLE:
            sniff(
                iface=self.interface,
                filter="arp",
                prn=self.process_packet,
                store=False,
            )
        else:
            print("[-] Scapy not available. Install with: pip install scapy")
            print("[*] Falling back to tcpdump-based monitoring...")
            self._monitor_with_tcpdump()

    def _monitor_with_tcpdump(self):
        """Fallback monitoring using tcpdump."""
        cmd = ['tcpdump', '-i', self.interface, '-l', '-n', 'arp']
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True)
        try:
            for line in proc.stdout:
                parts = line.strip().split()
                if 'is-at' in parts:
                    try:
                        ip_idx = parts.index('is-at') - 1
                        mac_idx = parts.index('is-at') + 1
                        src_ip = parts[ip_idx]
                        src_mac = parts[mac_idx].lower()
                        self.check_gateway_spoofing(src_ip, src_mac)
                        self.check_mac_change(src_ip, src_mac)
                        self.arp_table[src_ip] = src_mac
                    except (IndexError, ValueError):
                        continue
        except KeyboardInterrupt:
            proc.terminate()

    def generate_report(self) -> dict:
        """Generate summary report of detected anomalies."""
        return {
            'monitoring_interface': self.interface,
            'gateway': {'ip': self.gateway_ip, 'mac': self.gateway_mac},
            'total_alerts': len(self.alerts),
            'arp_table_size': len(self.arp_table),
            'alerts': self.alerts,
        }


if __name__ == '__main__':
    if len(sys.argv) < 4:
        print("Usage: python process.py <interface> <gateway_ip> <gateway_mac>")
        print("Example: python process.py eth0 10.0.1.1 aa:bb:cc:dd:ee:01")
        sys.exit(1)

    detector = ARPPoisonDetector(
        interface=sys.argv[1],
        gateway_ip=sys.argv[2],
        gateway_mac=sys.argv[3],
    )

    try:
        detector.start_monitoring()
    except KeyboardInterrupt:
        print("\n\n[*] Monitoring stopped.")
        report = detector.generate_report()
        print(f"[*] Total alerts generated: {report['total_alerts']}")
        print(f"[*] ARP table entries: {report['arp_table_size']}")
```

## Medidas de Prevención

### Controles de Capa 2

1. **Inspección Dinámica de ARP (DAI)** - Valida los paquetes ARP contra la tabla de enlaces de DHCP snooping
2. **DHCP Snooping** - Construye una base de datos confiable de enlaces IP-MAC-puerto
3. **Seguridad de Puerto (Port Security)** - Limita las direcciones MAC por puerto
4. **VLANs Privadas** - Restringe la comunicación entre hosts en la misma VLAN

### Controles de Red

1. **Entradas ARP Estáticas** - Para infraestructura crítica (puertas de enlace, DNS, DHCP)
2. **Segmentación de Red** - Reduce el tamaño del dominio de difusión con VLANs
3. **Autenticación 802.1X** - Autentica los dispositivos antes del acceso a la red
4. **Protocolos Cifrados** - Usa SSH, HTTPS y TLS para proteger los datos incluso si son interceptados

## Mejores Prácticas

- **Defensa en Profundidad** - Combina DAI, ARPWatch y monitoreo personalizado para una cobertura integral
- **DHCP Snooping Primero** - Habilita siempre DHCP snooping antes de DAI (DAI depende de la base de datos de snooping)
- **ARP Estático para Puertas de Enlace** - Configura entradas ARP estáticas en servidores críticos para la puerta de enlace predeterminada
- **Monitorear ARP Gratuito** - Presta especial atención a las respuestas ARP no solicitadas
- **Dominios de Difusión Pequeños** - Usa VLANs para limitar el alcance de los ataques basados en ARP
- **Auditorías Regulares** - Compara periódicamente las tablas ARP entre dispositivos para identificar anomalías

## Referencias

- [NIST SP 800-54 - Seguridad del Protocolo Border Gateway](https://csrc.nist.gov/publications/detail/sp/800-54/final)
- [Guía de Configuración de DAI de Cisco](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/16-12/configuration_guide/sec/b_1612_sec_9300_cg/configuring_dynamic_arp_inspection.html)
- [Guía de Envenenamiento ARP de Comparitech](https://www.comparitech.com/blog/information-security/arp-poisoning-spoofing-detect-prevent/)
- [Técnicas de Envenenamiento ARP de Okta](https://www.okta.com/identity-101/arp-poisoning/)
