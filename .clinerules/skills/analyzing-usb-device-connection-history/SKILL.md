---
name: analisis-historial-conexion-dispositivo-usb
description: Correlaciona claves del registro de Windows (USBSTOR, MountedDevices), eventos de registro,
  y setupapi.dev.registro para reconstruir el historial de conexión de dispositivos USB, primeras/últimas marcas temporales
  de inserción, y asignaciones de letras de unidad. Úsalo cuando investigues el uso de medios removibles,
  rastree la procedencia del dispositivo o construyas una línea temporal para sospecha de exfiltración de datos.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forensics
- usb-forensics
- removable-media
- registry-analysis
- data-exfiltration
- device-history
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1052.001
- T1025
- T1091
- T1005
- T1074.001
---
# Análisis del historial de conexión de dispositivos USB

## Cuándo usarlo
- Cuando investigues potencial exfiltración de datos mediante dispositivos de almacenamiento removible
- durante investigaciones de amenazas internas para rastrear el uso de dispositivos USB
- Para auditorías de cumplimiento verificando la aplicación de políticas de medios removibles
- Cuando correlaciones conexiones USB con eventos de acceso y copia de archivos
- Para establecer una línea temporal de conexiones de dispositivos durante un incidente

## Requisitos previos
- Imagen forense o hives del registro extraídos y registros de eventos
- Acceso a los hives del registro: sistema, SOFTWARE, y NTUSER.DAT
- Registros de SetupAPI (setupapi.dev.registro)
- Registros de eventos de Windows (sistema, seguridad, DriverFrameworks-UsbMode)
- USBDeview, USB Forensic Tracker, o RegRipper
- Conocimiento sobre la identificación de dispositivos USB (VID, PID, número de serie)

## Flujo de trabajo

### Paso 1: Extrae artefactos relacionados con USB

```bash
# Mount forensic image and copy relevant artifacts
mount -o ro,loop,offset=$((2048*512)) /cases/case-2024-001/images/evidence.dd /mnt/evidence

mkdir -p /cases/case-2024-001/usb/

# Registry hives
cp /mnt/evidence/Windows/System32/config/SYSTEM /cases/case-2024-001/usb/
cp /mnt/evidence/Windows/System32/config/SOFTWARE /cases/case-2024-001/usb/
cp /mnt/evidence/Users/*/NTUSER.DAT /cases/case-2024-001/usb/

# SetupAPI logs (first connection timestamps)
cp /mnt/evidence/Windows/INF/setupapi.dev.log /cases/case-2024-001/usb/

# Event logs
cp /mnt/evidence/Windows/System32/winevt/Logs/System.evtx /cases/case-2024-001/usb/
cp "/mnt/evidence/Windows/System32/winevt/Logs/Microsoft-Windows-DriverFrameworks-UserMode%4Operational.evtx" \
   /cases/case-2024-001/usb/ 2>/dev/null
cp "/mnt/evidence/Windows/System32/winevt/Logs/Microsoft-Windows-Partition%4Diagnostic.evtx" \
   /cases/case-2024-001/usb/ 2>/dev/null
```

### Paso 2: Analiza la clave del registro USBSTOR

```bash
# Extract USBSTOR entries from SYSTEM hive
python3 << 'PYEOF'
from Registry import Registry
import json

reg = Registry.Registry("/cases/case-2024-001/usb/SYSTEM")

# Find current ControlSet
select = reg.open("Select")
current = select.value("Current").value()
controlset = f"ControlSet{current:03d}"

# Parse USBSTOR
usbstor_path = f"{controlset}\\Enum\\USBSTOR"
usbstor = reg.open(usbstor_path)

devices = []
print("=== USBSTOR DEVICES ===\n")

for device_class in usbstor.subkeys():
    # Format: Disk&Ven_VENDOR&Prod_PRODUCT&Rev_REVISION
    class_name = device_class.name()
    parts = class_name.split('&')
    vendor = parts[1].replace('Ven_', '') if len(parts) > 1 else 'Unknown'
    product = parts[2].replace('Prod_', '') if len(parts) > 2 else 'Unknown'
    revision = parts[3].replace('Rev_', '') if len(parts) > 3 else 'Unknown'

    for instance in device_class.subkeys():
        serial = instance.name()
        last_write = instance.timestamp()

        device_info = {
            'vendor': vendor,
            'product': product,
            'revision': revision,
            'serial': serial,
            'last_connected': str(last_write),
        }

        # Get friendly name if available
        try:
            friendly = instance.value("FriendlyName").value()
            device_info['friendly_name'] = friendly
        except:
            pass

        # Get device parameters
        try:
            params = instance.subkey("Device Parameters")
            try:
                device_info['class_guid'] = params.value("ClassGUID").value()
            except:
                pass
        except:
            pass

        devices.append(device_info)
        print(f"Device: {vendor} {product}")
        print(f"  Serial: {serial}")
        print(f"  Last Connected: {last_write}")
        print(f"  Friendly Name: {device_info.get('friendly_name', 'N/A')}")
        print()

# Save results
with open('/cases/case-2024-001/analysis/usb_devices.json', 'w') as f:
    json.dump(devices, f, indent=2)

print(f"\nTotal USB storage devices found: {len(devices)}")
PYEOF
```

### Paso 3: Extrae asignaciones de letras de unidad y asociaciones de uso

```bash
# Parse MountedDevices from SYSTEM hive
python3 << 'PYEOF'
from Registry import Registry
import struct

reg = Registry.Registry("/cases/case-2024-001/usb/SYSTEM")

mounted = reg.open("MountedDevices")

print("=== MOUNTED DEVICES (Drive Letter Assignments) ===\n")
for value in mounted.values():
    name = value.name()
    data = value.value()

    if name.startswith("\\DosDevices\\"):
        drive_letter = name.replace("\\DosDevices\\", "")
        if len(data) > 24:
            # USB device - contains device path string
            try:
                device_path = data.decode('utf-16-le').strip('\x00')
                if 'USBSTOR' in device_path or 'USB#' in device_path:
                    print(f"  {drive_letter} -> {device_path}")
            except:
                pass
        else:
            # Fixed disk - contains disk signature + offset
            disk_sig = struct.unpack('<I', data[0:4])[0]
            offset = struct.unpack('<Q', data[4:12])[0]
            print(f"  {drive_letter} -> Disk Signature: 0x{disk_sig:08X}, Offset: {offset}")
PYEOF

# Parse user MountPoints2 (which user accessed which devices)
python3 << 'PYEOF'
from Registry import Registry
import os, glob

print("\n=== USER MOUNT POINTS (MountPoints2) ===\n")

for ntuser in glob.glob("/cases/case-2024-001/usb/NTUSER*.DAT"):
    try:
        reg = Registry.Registry(ntuser)
        mp2 = reg.open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2")

        print(f"User hive: {os.path.basename(ntuser)}")
        for key in mp2.subkeys():
            guid = key.name()
            last_write = key.timestamp()
            if '{' in guid:
                print(f"  Volume: {guid} | Last accessed: {last_write}")
        print()
    except Exception as e:
        print(f"  Error parsing {ntuser}: {e}")
PYEOF
```

### Paso 4: Extrae las primeras marcas temporales de conexión desde SetupAPI

```bash
# Parse setupapi.dev.log for USB device first-install timestamps
python3 << 'PYEOF'
import re

print("=== SETUPAPI USB DEVICE INSTALLATIONS ===\n")

with open('/cases/case-2024-001/usb/setupapi.dev.log', 'r', errors='ignore') as f:
    content = f.read()

# Find USB device installation sections
pattern = r'>>>\s+\[Device Install.*?\n.*?Section start (\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}).*?\n(.*?)<<<'
matches = re.findall(pattern, content, re.DOTALL)

usb_installs = []
for timestamp, section in matches:
    if 'USBSTOR' in section or 'USB\\VID' in section:
        # Extract device ID
        dev_match = re.search(r'(USBSTOR\\[^\s]+|USB\\VID_\w+&PID_\w+[^\s]*)', section)
        if dev_match:
            device_id = dev_match.group(1)
            usb_installs.append({
                'first_install': timestamp,
                'device_id': device_id
            })
            print(f"  {timestamp} | {device_id}")

print(f"\nTotal USB installations found: {len(usb_installs)}")
PYEOF

# Parse Windows Event Logs for USB events
# Event IDs: 2003, 2010, 2100, 2102 (DriverFrameworks-UserMode)
# Event IDs: 6416 (Security - new external device recognized)
python3 << 'PYEOF'
import json
from evtx import PyEvtxParser

try:
    parser = PyEvtxParser("/cases/case-2024-001/usb/System.evtx")

    print("\n=== SYSTEM EVENT LOG USB EVENTS ===\n")
    for record in parser.records_json():
        data = json.loads(record['data'])
        event_id = str(data['Event']['System']['EventID'])

        # USB device connection events
        if event_id in ('20001', '20003', '10000', '10100'):
            timestamp = data['Event']['System']['TimeCreated']['#attributes']['SystemTime']
            event_data = data['Event'].get('UserData', data['Event'].get('EventData', {}))
            print(f"  [{timestamp}] EventID {event_id}: {json.dumps(event_data, default=str)[:200]}")
except Exception as e:
    print(f"Error: {e}")
PYEOF
```

### Paso 5: Construye la línea temporal de actividad USB e informa

```bash
# Compile all USB evidence into a unified timeline
python3 << 'PYEOF'
import json, csv

timeline = []

# Load USBSTOR data
with open('/cases/case-2024-001/analysis/usb_devices.json') as f:
    devices = json.load(f)

for device in devices:
    timeline.append({
        'timestamp': device['last_connected'],
        'source': 'USBSTOR Registry',
        'device': f"{device['vendor']} {device['product']}",
        'serial': device['serial'],
        'event': 'Last Connected',
        'detail': device.get('friendly_name', '')
    })

# Sort chronologically
timeline.sort(key=lambda x: x['timestamp'])

# Write timeline CSV
with open('/cases/case-2024-001/analysis/usb_timeline.csv', 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=['timestamp', 'source', 'device', 'serial', 'event', 'detail'])
    writer.writeheader()
    writer.writerows(timeline)

print(f"USB Timeline: {len(timeline)} events written to usb_timeline.csv")

# Print summary
print("\n=== USB DEVICE SUMMARY ===")
for entry in timeline:
    print(f"  {entry['timestamp']} | {entry['device']} | {entry['serial'][:20]} | {entry['event']}")
PYEOF
```

## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| USBSTOR | Clave del registro que almacena la identificación y datos de conexión de dispositivos de almacenamiento USB |
| VID/PID | ID del fabricante y modelo del dispositivo USB, únicos para identificar el fabricante y modelo |
| Número de serie del dispositivo | Identificador único para dispositivos USB individuales (algunos dispositivos comparten números de serie) |
| MountedDevices | Clave del registro que mapea GUIDs de volúmenes y letras de unidad a dispositivos físicos |
| MountPoints2 | Clave del registro por usuario que muestra qué volúmenes accedió el usuario |
| Registro de SetupAPI | Registro de instalación de controladores de Windows que registra las primeras conexiones de dispositivos |
| DeviceContainers | Clave del registro en el hive SOFTWARE con metadatos y marcas temporales del dispositivo |
| EMDMgmt | Clave del registro que rastrea dispositivos compatibles con ReadyBoost, con números de serie y marcas temporales |

## Herramientas & sistemas

| Herramienta | Propósito |
|------|---------|
| USB Forensic Tracker | Herramienta especializada para extraer el historial de dispositivos USB |
| USBDeview | Herramienta de NirSoft que lista todos los dispositivos USB conectados al sistema |
| RegRipper (plugin usbstor) | Extracción automatizada de artefactos USB desde hives del registro |
| Registry Explorer | Análisis interactivo del registro para claves relacionadas con USB |
| KAPE | Recopilación automatizada de artefactos relacionados con USB |
| Plaso/log2timeline | Creación de línea temporal incluyendo eventos de conexión USB |
| FTK Imager | Imagen forense que incluye medios removibles |
| Velociraptor | Agente de endpoint con búsqueda de artefactos del historial de dispositivos USB |

## Escenarios comunes

**Escenario 1: Exfiltración de datos por empleado que se va**
Extrae entradas de USBSTOR para identificar todos los dispositivos USB conectados, correlaciona números de serie de dispositivo con MountPoints2 para confirmar el acceso del usuario, cruza las marcas temporales con registros de acceso a archivos y jump list de archivos recientes, verifica patrones de copia de grandes archivos en el diario USN.

**Escenario 2: Dispositivo no autorizado en sistema seguro**
Audita todas las entradas de USBSTOR contra una lista de dispositivos aprobados, identifica dispositivos no autorizados por VID/PID que no coinciden con hardware aprobado corporativamente, determina cuándo fue conectado el dispositivo no autorizado por primera y última vez, verifica si se transfirieron datos.

**Escenario 3: Entrega de malware mediante USB**
Identifica el dispositivo USB conectado justo antes de la ejecución del malware (marcas temporales de Prefetch), extrae la información del fabricante y número de serie del dispositivo, verifica si se habilitó autorun para el dispositivo, busca lanzamientos de ejecutables desde la letra de unidad removible en Prefetch y ShimCache.

**Escenario 4: Rastreo de un dispositivo USB específico a través de múltiples sistemas**
Busca por el mismo número de serie del dispositivo en USBSTOR a través de todas las imágenes forenses, construye un mapa de qué sistemas conectó el dispositivo y cuándo, identifica la ruta cronológica del dispositivo a través de la organización, correlaciona con registros de acceso a compartidos de red.

## Formato de salida

```
USB Device History Analysis:
  System: DESKTOP-ABC123 (Windows 10 Pro)
  Total USB Storage Devices: 12
  Analysis Sources: USBSTOR, MountedDevices, MountPoints2, SetupAPI, Event Logs

  Device Inventory:
    1. Kingston DataTraveler 3.0 (Serial: 0019E06B4521A2B0)
       First Connected:  2024-01-10 09:15:32 (SetupAPI)
       Last Connected:   2024-01-18 14:30:00 (USBSTOR)
       Drive Letter:     E:
       User Access:      suspect_user (MountPoints2)

    2. WD My Passport (Serial: 575834314131363035)
       First Connected:  2024-01-15 20:00:00
       Last Connected:   2024-01-15 23:45:00
       Drive Letter:     F:
       User Access:      suspect_user

  Suspicious Findings:
    - Kingston drive connected 15 times during investigation period
    - WD Passport connected only once, late evening (unusual hours)
    - Unknown device (VID_1234&PID_5678) connected 2024-01-17, no matching approved device

  Timeline: /cases/case-2024-001/analysis/usb_timeline.csv
```