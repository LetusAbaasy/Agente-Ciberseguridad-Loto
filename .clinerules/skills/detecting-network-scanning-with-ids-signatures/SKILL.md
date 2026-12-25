---
name: detección-de-escaneo-de-red-con-firmas-ids
description: Detecta reconocimiento de red y escaneo de puertos utilizando firmas
  IDS de Suricata y Snort, reglas de detección basadas en umbrales y análisis de
  anomalías de tráfico para identificar actividad de Nmap, Masscan y escaneo
  personalizado.
domain: ciberseguridad
subdomain: seguridad-de-red
tags:
- ids
- detección-nmap
- escaneo-de-puertos
- snort
- suricata
- reconocimiento
- seguridad-de-red
- detección-por-firmas
- reglas-por-umbrales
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

# Detección de Escaneo de Red con Firmas IDS

## Visión General

El escaneo de red suele ser la primera fase de un ataque, en la que los adversarios enumeran hosts activos, puertos abiertos, servicios en ejecución y versiones del sistema operativo utilizando herramientas como Nmap, Masscan, ZMap y escáneres personalizados. Detectar esta actividad de reconocimiento proporciona una alerta temprana de posibles ataques. Los sistemas IDS/IPS como Suricata y Snort pueden identificar el escaneo mediante detección basada en firmas (coincidencia de patrones de paquetes de escáneres conocidos), detección basada en umbrales (conteo de intentos de conexión a lo largo del tiempo) y detección de anomalías (identificación de patrones de tráfico inusuales). Esta habilidad cubre la escritura y el despliegue de firmas IDS para detección de escaneos, la configuración de alertas por umbrales y la correlación de actividad de escaneo con indicadores de ataques posteriores.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar escaneo de red con firmas IDS
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas de SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Suricata 7.0+ o Snort 3.0+ desplegado en modo IDS/IPS
- TAP de red o puerto SPAN para visibilidad del tráfico
- Conjunto de reglas Emerging Threats habilitado
- Infraestructura de registro para análisis de alertas (ELK Stack, Splunk)
- Comprensión básica de los patrones normales de tráfico de red

## Conceptos Clave

### Técnicas de Escaneo e Indicadores de Detección

| Tipo de Escaneo | Flag de Nmap | Características del Paquete | Método de Detección |
|-----------------|--------------|-----------------------------|---------------------|
| **TCP SYN** | `-sS` | Solo flag SYN, sin completar | Patrón SYN sin respuesta SYN/ACK |
| **TCP Connect** | `-sT` | Handshake completo de 3 vías | Múltiples conexiones desde un solo origen |
| **TCP FIN** | `-sF` | Solo flag FIN | FIN a puerto cerrado (respuesta RST) |
| **TCP Xmas** | `-sX` | Flags FIN+PSH+URG | Combinación inusual de flags |
| **TCP NULL** | `-sN` | Sin flags establecidos | Paquete TCP sin flags |
| **Escaneo UDP** | `-sU` | UDP a muchos puertos | Respuestas ICMP de puerto inalcanzable |
| **Escaneo ACK** | `-sA` | Solo flag ACK (sondeo de firewall) | Paquetes ACK no solicitados |
| **Escaneo SYN/ACK** | Personalizado | SYN+ACK sin SYN previo | Violación de estado |
| **OS Fingerprint** | `-O` | Opciones TCP/tamaños de ventana inusuales | Combinaciones específicas de opciones |
| **Detección de Versión** | `-sV` | Cadenas de sondeo de servicios | Cargas útiles de sondeo conocidas |

### Plantillas de Temporización de Nmap

| Plantilla | Flag de Nmap | Velocidad | Dificultad de Detección |
|-----------|--------------|-----------|-------------------------|
| Paranoid | `-T0` | 1 sondeo/5 min | Muy difícil |
| Sneaky | `-T1` | 1 sondeo/15 seg | Difícil |
| Polite | `-T2` | 1 sondeo/0.4 seg | Moderada |
| Normal | `-T3` | Paralelismo predeterminado | Fácil |
| Aggressive | `-T4` | Paralelo, espera de 1.25s | Muy fácil |
| Insane | `-T5` | Paralelismo máximo | Trivial |

## Flujo de Trabajo

### Paso 1: Desplegar Reglas de Detección de Escaneo en Suricata

Crea `/var/lib/suricata/rules/scan-detection.rules`:

```
# === TCP Scan Detection ===

# Detect TCP SYN scan (high volume SYN without completion)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN TCP SYN Scan Detected"; flags:S,12; threshold:type both,track by_src,count 30,seconds 10; classtype:attempted-recon; sid:5000001; rev:2;)

# Detect TCP FIN scan
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN TCP FIN Scan"; flags:F,12; threshold:type both,track by_src,count 20,seconds 60; classtype:attempted-recon; sid:5000002; rev:1;)

# Detect TCP Xmas scan (FIN+PSH+URG)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN TCP Xmas Tree Scan"; flags:FPU,12; classtype:attempted-recon; sid:5000003; rev:1;)

# Detect TCP NULL scan (no flags)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN TCP NULL Scan"; flags:0,12; classtype:attempted-recon; sid:5000004; rev:1;)

# Detect ACK scan (firewall probing)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN TCP ACK Scan"; flags:A,12; flow:stateless; threshold:type both,track by_src,count 50,seconds 30; classtype:attempted-recon; sid:5000005; rev:1;)

# Detect SYN+ACK scan (unusual stateless probe)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN TCP SYN-ACK Scan"; flags:SA,12; flow:stateless; threshold:type both,track by_src,count 30,seconds 30; classtype:attempted-recon; sid:5000006; rev:1;)

# === UDP Scan Detection ===

# Detect UDP port scan
alert udp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN UDP Port Scan"; threshold:type both,track by_src,count 30,seconds 10; classtype:attempted-recon; sid:5000010; rev:1;)

# === Nmap Specific Detection ===

# Detect Nmap OS fingerprinting (T1 probe - ECN SYN)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN Nmap OS Fingerprint Probe"; flags:SEC,12; window:1; classtype:attempted-recon; sid:5000020; rev:1;)

# Detect Nmap window scan (specific window size patterns)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN Nmap Window Size Probe"; flags:A,12; flow:stateless; window:1024; threshold:type both,track by_src,count 10,seconds 30; classtype:attempted-recon; sid:5000021; rev:1;)

# Detect Nmap version detection probes
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN Nmap Service Version Probe"; flow:established; content:"HELP"; depth:4; threshold:type both,track by_src,count 5,seconds 60; classtype:attempted-recon; sid:5000022; rev:1;)

# Detect Nmap scripting engine (NSE)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN Nmap NSE HTTP Script"; http.user_agent; content:"Nmap Scripting Engine"; classtype:attempted-recon; sid:5000023; rev:1;)

# === Masscan Detection ===

# Detect Masscan SYN scan (specific window size)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN Masscan SYN Scan Detected"; flags:S,12; window:1024; threshold:type both,track by_src,count 100,seconds 10; classtype:attempted-recon; sid:5000030; rev:1;)

# === Internal Scan Detection ===

# Detect internal host scanning (lateral movement recon)
alert tcp $HOME_NET any -> $HOME_NET any (msg:"SCAN Internal Network Scan Detected"; flags:S,12; threshold:type both,track by_src,count 50,seconds 30; classtype:attempted-recon; sid:5000040; rev:1;)

# Detect internal ICMP sweep
alert icmp $HOME_NET any -> $HOME_NET any (msg:"SCAN Internal ICMP Sweep"; itype:8; threshold:type both,track by_src,count 30,seconds 10; classtype:attempted-recon; sid:5000041; rev:1;)
```

### Paso 2: Configurar la Detección Basada en Umbrales

Edita `/etc/suricata/threshold.config`:

```
# Suppress scan alerts from authorized vulnerability scanners
suppress gen_id 1, sig_id 5000001, track by_src, ip 10.0.5.100
suppress gen_id 1, sig_id 5000001, track by_src, ip 10.0.5.101

# Rate-limit scan alerts to prevent log flooding
rate_filter gen_id 1, sig_id 5000001, track by_src, count 5, seconds 300, new_action alert, timeout 600
rate_filter gen_id 1, sig_id 5000040, track by_src, count 3, seconds 300, new_action alert, timeout 600

# Event filter for critical internal scans
event_filter gen_id 1, sig_id 5000040, type both, track by_src, count 1, seconds 60
```

### Paso 3: Script de Análisis de Detección de Escaneo

```python
#!/usr/bin/env python3
"""Analyze IDS alerts for network scanning activity and generate reports."""

import json
import sys
from collections import defaultdict
from datetime import datetime


class ScanDetector:
    """Correlate IDS alerts to identify scanning campaigns."""

    def __init__(self):
        self.scan_events = defaultdict(lambda: {
            'source_ip': '',
            'target_ips': set(),
            'target_ports': set(),
            'scan_types': set(),
            'alert_count': 0,
            'first_seen': None,
            'last_seen': None,
            'signatures': defaultdict(int),
        })

    def process_eve_json(self, filepath: str):
        """Process Suricata EVE JSON alert log."""
        with open(filepath, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line)
                    if event.get('event_type') != 'alert':
                        continue

                    alert = event.get('alert', {})
                    sig = alert.get('signature', '')

                    if 'SCAN' not in sig:
                        continue

                    src_ip = event.get('src_ip', '')
                    dst_ip = event.get('dest_ip', '')
                    dst_port = event.get('dest_port', 0)
                    ts = datetime.fromisoformat(
                        event['timestamp'].replace('Z', '+00:00')
                    )

                    scanner = self.scan_events[src_ip]
                    scanner['source_ip'] = src_ip
                    scanner['target_ips'].add(dst_ip)
                    scanner['target_ports'].add(dst_port)
                    scanner['alert_count'] += 1
                    scanner['signatures'][sig] += 1

                    if 'SYN' in sig:
                        scanner['scan_types'].add('SYN Scan')
                    elif 'FIN' in sig:
                        scanner['scan_types'].add('FIN Scan')
                    elif 'Xmas' in sig:
                        scanner['scan_types'].add('Xmas Scan')
                    elif 'NULL' in sig:
                        scanner['scan_types'].add('NULL Scan')
                    elif 'UDP' in sig:
                        scanner['scan_types'].add('UDP Scan')
                    elif 'Nmap' in sig:
                        scanner['scan_types'].add('Nmap Detected')
                    elif 'Masscan' in sig:
                        scanner['scan_types'].add('Masscan Detected')
                    elif 'Internal' in sig:
                        scanner['scan_types'].add('Internal Scan')

                    if scanner['first_seen'] is None or ts < scanner['first_seen']:
                        scanner['first_seen'] = ts
                    if scanner['last_seen'] is None or ts > scanner['last_seen']:
                        scanner['last_seen'] = ts

                except (json.JSONDecodeError, KeyError, ValueError):
                    continue

    def generate_report(self):
        """Generate scan detection report."""
        scanners = sorted(
            self.scan_events.values(),
            key=lambda x: x['alert_count'],
            reverse=True
        )

        print(f"\n{'='*70}")
        print("NETWORK SCAN DETECTION REPORT")
        print(f"{'='*70}")
        print(f"Unique Scanning Sources: {len(scanners)}\n")

        for scanner in scanners:
            targets = len(scanner['target_ips'])
            ports = len(scanner['target_ports'])
            duration = (scanner['last_seen'] - scanner['first_seen']).total_seconds() \
                if scanner['first_seen'] and scanner['last_seen'] else 0

            is_internal = scanner['source_ip'].startswith(('10.', '172.', '192.168.'))
            severity = "CRITICAL" if is_internal else \
                       "HIGH" if targets > 50 or ports > 100 else "MEDIUM"

            print(f"[{severity}] Scanner: {scanner['source_ip']}")
            print(f"  Type: {'INTERNAL' if is_internal else 'EXTERNAL'}")
            print(f"  Scan Types: {', '.join(scanner['scan_types'])}")
            print(f"  Target Hosts: {targets}, Target Ports: {ports}")
            print(f"  Total Alerts: {scanner['alert_count']}")
            print(f"  Duration: {duration:.0f}s")
            print(f"  First Seen: {scanner['first_seen']}")
            print(f"  Top Signatures:")
            for sig, count in sorted(
                scanner['signatures'].items(), key=lambda x: x[1], reverse=True
            )[:5]:
                print(f"    - {sig}: {count}")
            print()


if __name__ == '__main__':
    detector = ScanDetector()
    log_file = sys.argv[1] if len(sys.argv) > 1 else '/var/log/suricata/eve.json'
    detector.process_eve_json(log_file)
    detector.generate_report()
```

## Playbook de Respuesta

1. **Clasificación (Triage)** - Determinar si el escaneo proviene de un escáner autorizado o de una fuente desconocida
2. **Enriquecimiento** - Buscar la dirección IP de origen en fuentes de inteligencia de amenazas
3. **Evaluación del Alcance** - Contar objetivos y puertos únicos para medir la amplitud del escaneo
4. **Bloqueo** - Agregar escáneres externos agresivos a la lista de bloqueo del firewall
5. **Investigación Interna** - Los escaneos internos pueden indicar un host comprometido; aislar e investigar
6. **Correlación** - Verificar si el escaneo fue seguido por intentos de explotación

## Mejores Prácticas

- **Lista Blanca de Escáneres Autorizados** - Suprimir alertas de direcciones IP de escáneres de vulnerabilidades conocidos
- **Enfoque en Escaneos Internos** - El escaneo interno tiene mayor severidad que el externo (indica compromiso)
- **Ajuste de Umbrales** - Ajustar los umbrales según el entorno; una red /16 genera más ruido de escaneo
- **Correlacionar con Otras Alertas** - Combinar la detección de escaneo con alertas de explotación para visibilidad de la kill chain
- **Análisis Basado en Horario** - Los escaneos en horarios inusuales (3 AM) ameritan mayor prioridad
- **Limitar la Tasa de Alertas** - Evitar que las inundaciones de escaneo saturen el SIEM con ruido

## Referencias

- [Suricata Rules Documentation](https://docs.suricata.io/en/latest/rules/index.html)
- [Nmap IDS Evasion Techniques](https://nmap.org/book/subvert-ids.html)
- [OPNsense Suricata Nmap Detection Rules](https://github.com/aleksibovellan/opnsense-suricata-nmaps)
- [Emerging Threats Ruleset](https://rules.emergingthreats.net/)
