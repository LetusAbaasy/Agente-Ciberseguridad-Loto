---
name: evaluacion-seguridad-inalambrica-con-kismet
description: Realiza evaluaciones de seguridad de redes inalámbricas utilizando Kismet
  para detectar puntos de acceso no autorizados (rogue AP), SSID ocultos, cifrado débil
  y clientes no autorizados mediante monitoreo pasivo de radiofrecuencia.
domain: cybersecurity
subdomain: network-security
tags:
- kismet
- seguridad-inalambrica
- evaluacion-wifi
- rogue-ap
- 802.11
- wardriving
- wids
- ids-inalambrico
- monitoreo-rf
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
- T1573
---

# Evaluación de seguridad inalámbrica con Kismet

## Resumen

Kismet es un detector de redes inalámbricas, rastreador de paquetes y sistema de detección de intrusiones inalámbricas (WIDS) de código abierto compatible con 802.11a/b/g/n/ac/ax. A diferencia de los escáneres activos, Kismet opera en modo monitor pasivo, lo que lo hace indetectable para las redes evaluadas. Captura tramas 802.11 sin procesar e identifica puntos de acceso, clientes, solicitudes de sonda y tipos de cifrado sin transmitir ningún paquete. Esta habilidad cubre el despliegue de Kismet para evaluaciones integrales de seguridad inalámbrica, la identificación de puntos de acceso no autorizados, la detección de cifrado débil, el mapeo de redes ocultas y el análisis del comportamiento de clientes.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren evaluación inalámbrica con Kismet
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Prerrequisitos

- Sistema Linux (Kali Linux, Ubuntu 22.04+) con Kismet 2023+ instalado
- Adaptador inalámbrico compatible con modo monitor (p. ej., Alfa AWUS036ACH, TP-Link TL-WN722N v1)
- Autorización por escrito para la evaluación inalámbrica (requisito legal)
- Receptor GPS (opcional, para mapeo de geolocalización)
- Documentación de la red inalámbrica del entorno objetivo

## Conceptos fundamentales

### Arquitectura de Kismet

Kismet utiliza una arquitectura cliente-servidor:

- **kismet** - Proceso principal del servidor que captura y procesa paquetes
- **kismet_cap_linux_wifi** - Fuente de captura para interfaces WiFi de Linux
- **kismet_cap_linux_bluetooth** - Fuente de captura para Bluetooth
- **Web UI** - Interfaz basada en navegador en http://localhost:2501

### Tipos de tramas inalámbricas

| Tipo de trama | Propósito | Relevancia de seguridad |
|---------------|-----------|-------------------------|
| Beacon | El AP anuncia su presencia | SSID, cifrado, fabricante |
| Probe Request | El cliente busca redes | Revela redes preferidas |
| Probe Response | El AP responde a la sonda del cliente | Divulgación de SSID oculto |
| Authentication | El cliente se autentica ante el AP | Identificación del tipo de autenticación |
| Deauthentication | Desconecta al cliente del AP | Posible indicador de ataque |
| Association | El cliente se une a la red | Relación cliente-AP |

### Evaluación del cifrado

| Cifrado | Estado | Riesgo |
|---------|--------|--------|
| Abierta (sin cifrado) | Insegura | Crítico - todo el tráfico es visible |
| WEP | Roto | Crítico - descifrable en minutos |
| WPA-TKIP | Obsoleto | Alto - vulnerabilidades conocidas |
| WPA2-PSK (CCMP) | Aceptable | Medio - depende de la robustez de la frase de contraseña |
| WPA2-Enterprise (802.1X) | Recomendado | Bajo - basado en certificados |
| WPA3-SAE | Mejor práctica | Bajo - resistente a ataques sin conexión |

## Flujo de trabajo

### Paso 1: Preparar el adaptador inalámbrico

```bash
# Identify wireless interfaces
iwconfig

# Check adapter capabilities
iw list | grep -A 10 "Supported interface modes"

# Kill processes that may interfere
sudo airmon-ng check kill

# Enable monitor mode
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up

# Verify monitor mode
iw dev wlan0 info | grep type
```

### Paso 2: Configurar y lanzar Kismet

Edite `/etc/kismet/kismet.conf`:

```ini
# Data sources
source=wlan0:name=WiFi-Monitor,channel_hop=true,channel_hoprate=5/sec

# Logging configuration
log_types=kismet,pcapng
log_prefix=/opt/kismet/logs/assessment

# Enable all 802.11 channels (2.4GHz and 5GHz)
channel_hop_speed=5
channel_list=IEEE80211:1,2,3,4,5,6,7,8,9,10,11,36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,149,153,157,161,165

# GPS configuration (if available)
gps=gpsd:host=localhost,port=2947

# Alert configuration
alert=ADVCRYPTCHANGE,5/min,1/sec
alert=BSSTIMESTAMP,5/min,1/sec
alert=CRYPTODROP,5/min,1/sec
alert=DISASSOCTRAFFIC,10/min,1/sec
alert=DEAUTHFLOOD,10/min,2/sec
alert=PROBENOMFP,5/min,1/sec
```

Inicie Kismet:

```bash
# Start Kismet server
sudo kismet -c wlan0

# Access web interface
# Open browser to http://localhost:2501
# Default credentials: kismet / kismet (change immediately)
```

### Paso 3: Realizar escaneos de evaluación

**Detección de puntos de acceso no autorizados (Rogue AP):**

```bash
# Export device list via Kismet REST API
curl -u kismet:kismet http://localhost:2501/devices/summary/devices.json | \
    python3 -m json.tool > all_devices.json

# Filter for access points
curl -u kismet:kismet \
    'http://localhost:2501/devices/summary/devices.json' \
    -d 'json={"fields":["kismet.device.base.macaddr","kismet.device.base.name","kismet.device.base.type","kismet.device.base.crypt","kismet.device.base.channel","kismet.device.base.manuf","dot11.device/dot11.device.advertised_ssid_map/dot11.advertisedssid.ssid"]}' \
    > access_points.json
```

**Análisis de sondas de clientes:**

Las solicitudes de sonda revelan redes a las que los clientes se han conectado anteriormente, lo que puede indicar:
- Dispositivos corporativos conectándose a redes domésticas inseguras
- Dispositivos buscando SSID conocidos como maliciosos (susceptibilidad a *evil twin*)
- Dispositivos personales no autorizados en el espacio corporativo

### Paso 4: Analizar resultados

Script de análisis en Python para la base de datos de Kismet:

```python
#!/usr/bin/env python3
"""Analyze Kismet capture database for wireless security findings."""

import sqlite3
import json
import sys
from collections import defaultdict


def analyze_kismet_db(db_path: str):
    """Analyze Kismet SQLite database for security issues."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    findings = []

    # Query all devices
    cursor.execute("""
        SELECT devmac, type, device
        FROM devices
    """)

    devices = cursor.fetchall()
    ap_count = 0
    client_count = 0
    open_networks = []
    wep_networks = []
    wpa_tkip_networks = []
    hidden_networks = []
    all_aps = []

    for mac, dev_type, device_json in devices:
        try:
            device = json.loads(device_json)
        except json.JSONDecodeError:
            continue

        base = device.get('kismet.device.base.type', '')

        if 'Wi-Fi AP' in base or 'Wi-Fi Device' in base:
            ap_count += 1
            ssid_map = device.get('dot11.device', {}).get(
                'dot11.device.advertised_ssid_map', []
            )
            crypt = device.get('kismet.device.base.crypt', '')
            name = device.get('kismet.device.base.name', 'Unknown')
            channel = device.get('kismet.device.base.channel', '')
            manuf = device.get('kismet.device.base.manuf', 'Unknown')

            ap_info = {
                'mac': mac,
                'ssid': name,
                'encryption': crypt,
                'channel': channel,
                'manufacturer': manuf,
            }
            all_aps.append(ap_info)

            if 'None' in crypt or crypt == '':
                open_networks.append(ap_info)
            elif 'WEP' in crypt:
                wep_networks.append(ap_info)
            elif 'WPA+TKIP' in crypt and 'AES' not in crypt:
                wpa_tkip_networks.append(ap_info)

            for ssid_entry in ssid_map:
                if isinstance(ssid_entry, dict):
                    ssid = ssid_entry.get('dot11.advertisedssid.ssid', '')
                    if ssid == '' or ssid is None:
                        hidden_networks.append(ap_info)

        elif 'Wi-Fi Client' in base:
            client_count += 1

    # Generate findings
    print(f"\n{'='*70}")
    print("WIRELESS SECURITY ASSESSMENT REPORT")
    print(f"{'='*70}")
    print(f"\nTotal Access Points Detected: {ap_count}")
    print(f"Total Clients Detected: {client_count}")

    if open_networks:
        print(f"\n[CRITICAL] Open Networks (No Encryption): {len(open_networks)}")
        for net in open_networks:
            print(f"  - SSID: {net['ssid']}, MAC: {net['mac']}, "
                  f"Channel: {net['channel']}, Vendor: {net['manufacturer']}")

    if wep_networks:
        print(f"\n[CRITICAL] WEP-Encrypted Networks: {len(wep_networks)}")
        for net in wep_networks:
            print(f"  - SSID: {net['ssid']}, MAC: {net['mac']}, "
                  f"Channel: {net['channel']}")

    if wpa_tkip_networks:
        print(f"\n[HIGH] WPA-TKIP Networks (Deprecated): {len(wpa_tkip_networks)}")
        for net in wpa_tkip_networks:
            print(f"  - SSID: {net['ssid']}, MAC: {net['mac']}, "
                  f"Channel: {net['channel']}")

    if hidden_networks:
        print(f"\n[MEDIUM] Hidden SSIDs Detected: {len(hidden_networks)}")
        for net in hidden_networks:
            print(f"  - MAC: {net['mac']}, Channel: {net['channel']}, "
                  f"Vendor: {net['manufacturer']}")

    # Channel utilization analysis
    channel_usage = defaultdict(int)
    for ap in all_aps:
        ch = ap.get('channel', 'Unknown')
        channel_usage[ch] += 1

    print(f"\n[INFO] Channel Utilization:")
    for ch, count in sorted(channel_usage.items()):
        print(f"  Channel {ch}: {count} APs")

    conn.close()


if __name__ == '__main__':
    db_path = sys.argv[1] if len(sys.argv) > 1 else 'Kismet-*.kismet'
    analyze_kismet_db(db_path)
```

### Paso 5: Detectar puntos de acceso no autorizados (Rogue AP)

Compare los AP descubiertos con el inventario autorizado:

```python
#!/usr/bin/env python3
"""Detect rogue access points by comparing against authorized AP list."""

import json
import sys


def load_authorized_aps(filepath: str) -> set:
    """Load authorized AP MAC addresses from file."""
    authorized = set()
    with open(filepath, 'r') as f:
        for line in f:
            mac = line.strip().lower()
            if mac and not mac.startswith('#'):
                authorized.add(mac)
    return authorized


def detect_rogues(kismet_json: str, authorized_file: str):
    """Compare discovered APs against authorized list."""
    authorized = load_authorized_aps(authorized_file)

    with open(kismet_json, 'r') as f:
        devices = json.load(f)

    rogues = []
    for device in devices:
        mac = device.get('kismet.device.base.macaddr', '').lower()
        dev_type = device.get('kismet.device.base.type', '')

        if 'AP' in dev_type and mac not in authorized:
            rogues.append({
                'mac': mac,
                'ssid': device.get('kismet.device.base.name', 'Unknown'),
                'encryption': device.get('kismet.device.base.crypt', ''),
                'channel': device.get('kismet.device.base.channel', ''),
                'manufacturer': device.get('kismet.device.base.manuf', ''),
                'signal': device.get('kismet.device.base.signal', {}).get(
                    'kismet.common.signal.last_signal', 0),
            })

    if rogues:
        print(f"\n[ALERT] {len(rogues)} ROGUE ACCESS POINTS DETECTED\n")
        for rogue in rogues:
            print(f"  MAC: {rogue['mac']}")
            print(f"  SSID: {rogue['ssid']}")
            print(f"  Encryption: {rogue['encryption']}")
            print(f"  Channel: {rogue['channel']}")
            print(f"  Vendor: {rogue['manufacturer']}")
            print(f"  Signal: {rogue['signal']} dBm")
            print()
    else:
        print("No rogue access points detected.")


if __name__ == '__main__':
    if len(sys.argv) < 3:
        print("Usage: python detect_rogues.py <kismet_devices.json> <authorized_aps.txt>")
        sys.exit(1)
    detect_rogues(sys.argv[1], sys.argv[2])
```

## Lista de verificación de la evaluación

- [ ] Todos los AP autorizados identificados y verificados
- [ ] AP no autorizados (rogue) identificados y localizados
- [ ] Tipos de cifrado documentados para todos los SSID
- [ ] SSID ocultos descubiertos y documentados
- [ ] Solicitudes de sonda de clientes analizadas en busca de patrones sensibles
- [ ] Susceptibilidad a *evil twin* evaluada
- [ ] Estado de WPS verificado en todos los AP
- [ ] Límites de cobertura de señal mapeados
- [ ] Aislamiento de la red de invitados verificado
- [ ] Interfaces de administración no expuestas en la red inalámbrica

## Mejores prácticas

- **Autorización por escrito** - Obtenga siempre autorización firmada antes de realizar evaluaciones inalámbricas
- **Solo modo pasivo** - Use Kismet en modo pasivo; no transmita tramas de desautenticación ni solicitudes de sonda
- **Cobertura integral de canales** - Escanee ambas bandas (2,4 GHz y 5 GHz), incluidos los canales DFS
- **Múltiples ubicaciones** - Realice capturas desde varias ubicaciones físicas para obtener cobertura completa
- **Duración temporal** - Capture durante al menos 30 a 60 minutos para observar dispositivos intermitentes
- **Mapeo GPS** - Utilice GPS para crear mapas de calor para el análisis de límites de señal
- **Comparación con línea base** - Mantenga un inventario de AP autorizados y compárelo en cada evaluación

## Referencias

- [Documentación de Kismet](https://www.kismetwireless.net/docs/)
- [Recursos de Kismet en CISA](https://www.cisa.gov/resources-tools/services/kismet)
- [NIST SP 800-153 - Seguridad en redes inalámbricas](https://csrc.nist.gov/publications/detail/sp/800-153/final)
- [Especificación WPA3 de Wi-Fi Alliance](https://www.wi-fi.org/discover-wi-fi/security)