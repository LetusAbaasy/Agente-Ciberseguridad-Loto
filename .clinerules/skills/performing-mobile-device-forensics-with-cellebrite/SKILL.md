---
name: realizacion-de-forense-de-dispositivos-moviles-con-cellebrite
description: Adquiere y analiza datos de dispositivos móviles utilizando Cellebrite UFED Touch/4PC, UFED Physical Analyzer y alternativas de código abierto (ALEAPP, iLEAPP, MEAT, libimobiledevice) para extraer comunicaciones, registros de llamadas, datos de ubicación y artefactos de aplicaciones. Úsalo al extraer o recuperar evidencia eliminada de teléfonos inteligentes o tabletas durante investigaciones penales, corporativas o por uso indebido de empleados.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forense
- forense-movil
- cellebrite
- analisis-de-smartphones
- forense-ios
- forense-android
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

# Realización de forense de dispositivos móviles con Cellebrite

## Cuándo usar
- Al extraer evidencia de teléfonos inteligentes o tabletas durante una investigación
- Para recuperar mensajes eliminados, registros de llamadas y datos de ubicación de dispositivos móviles
- Durante investigaciones que involucren comunicaciones mediante aplicaciones de mensajería
- Al analizar datos de aplicaciones móviles en busca de evidencia de actividad ilícita
- En investigaciones corporativas relacionadas con el uso indebido de dispositivos móviles por parte de empleados

## Requisitos previos
- Cellebrite UFED Touch/4PC o UFED Physical Analyzer (con licencia)
- Herramientas alternativas de código abierto: ALEAPP, iLEAPP, MEAT, `libimobiledevice`
- Cables y adaptadores adecuados para el dispositivo objetivo
- Bolsa de Faraday para aislar el dispositivo de señales de red
- Autorización legal (orden judicial, consentimiento o política corporativa)
- Conocimiento de las estructuras de sistemas de archivos de iOS y Android

## Flujo de trabajo

### Paso 1: Preparar el dispositivo y el aislamiento

```bash
# CRITICAL: Immediately place device in airplane mode or Faraday bag
# This prevents remote wipe commands and additional data changes

# Document device state before acquisition
# Record: make, model, IMEI, serial number, OS version, screen lock status
# Photograph the device from all angles

# For Android - Enable USB debugging if accessible
# Settings > Developer Options > USB Debugging > Enable

# For iOS - Trust the forensic workstation
# When prompted on device, tap "Trust This Computer"

# If device is locked, document lock type (PIN, pattern, biometric)
# Cellebrite UFED can bypass certain lock types depending on device model

# Install open-source tools as alternatives
pip install aleapp    # Android Logs Events And Protobuf Parser
pip install ileapp    # iOS Logs Events And Properties Parser
sudo apt-get install libimobiledevice-utils  # iOS acquisition on Linux
```

### Paso 2: Realizar la adquisición del dispositivo

```bash
# === Cellebrite UFED Acquisition ===
# 1. Launch UFED 4PC or connect UFED Touch
# 2. Select Device > Identify device model automatically
# 3. Choose extraction type:
#    - Logical: App data, contacts, messages, call logs (fastest, least data)
#    - File System: Full file system access including databases
#    - Physical: Bit-for-bit image including deleted data (most complete)
#    - Advanced (Checkm8/GrayKey): For locked iOS devices (specific models)
# 4. Select output format and destination
# 5. Begin extraction

# === Open-source iOS acquisition with libimobiledevice ===
# List connected iOS devices
idevice_id -l

# Get device information
ideviceinfo -u <UDID>

# Create iOS backup (logical acquisition)
idevicebackup2 backup --full /cases/case-2024-001/mobile/ios_backup/

# For encrypted backups (contains more data including passwords)
idevicebackup2 backup --full --password /cases/case-2024-001/mobile/ios_backup/

# === Android acquisition with ADB ===
# List connected devices
adb devices

# Full backup (requires screen unlock)
adb backup -apk -shared -all -f /cases/case-2024-001/mobile/android_backup.ab

# Extract specific app data
adb shell pm list packages | grep -i "whatsapp\|telegram\|signal"
adb pull /data/data/com.whatsapp/ /cases/case-2024-001/mobile/whatsapp/

# For rooted Android devices - full filesystem
adb shell "su -c 'dd if=/dev/block/mmcblk0 bs=4096'" | \
   dd of=/cases/case-2024-001/mobile/android_physical.dd

# Hash the acquisition
sha256sum /cases/case-2024-001/mobile/*.dd > /cases/case-2024-001/mobile/acquisition_hashes.txt
```

### Paso 3: Analizar con ALEAPP (Android) o iLEAPP (iOS)

```bash
# === Android analysis with ALEAPP ===
# ALEAPP processes Android file system extractions
python3 -m aleapp \
   -t fs \
   -i /cases/case-2024-001/mobile/android_extraction/ \
   -o /cases/case-2024-001/analysis/aleapp_report/

# ALEAPP extracts and reports on:
# - Call logs, SMS/MMS messages
# - Chrome browser history and searches
# - WiFi connection history
# - Installed applications
# - Google account activity
# - Location data (Google Maps, Photos)
# - WhatsApp, Telegram, Signal messages
# - App usage statistics
# - Device settings and accounts

# === iOS analysis with iLEAPP ===
python3 -m ileapp \
   -t tar \
   -i /cases/case-2024-001/mobile/ios_backup.tar \
   -o /cases/case-2024-001/analysis/ileapp_report/

# iLEAPP extracts and reports on:
# - iMessage and SMS messages
# - Safari browsing history
# - WiFi and Bluetooth connections
# - Health data and location history
# - App usage (KnowledgeC)
# - Photos with EXIF/GPS data
# - Notes, Calendar, Reminders
# - Keychain data (if decryptable)
# - Screen time data
```

### Paso 4: Extraer datos de comunicaciones y mensajería

```bash
# Extract WhatsApp messages from Android
python3 << 'PYEOF'
import sqlite3
import os

# WhatsApp database location
db_path = "/cases/case-2024-001/mobile/android_extraction/data/data/com.whatsapp/databases/msgstore.db"

if os.path.exists(db_path):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Extract messages
    cursor.execute("""
        SELECT
            key_remote_jid AS contact,
            CASE WHEN key_from_me = 1 THEN 'SENT' ELSE 'RECEIVED' END AS direction,
            data AS message_text,
            datetime(timestamp/1000, 'unixepoch') AS msg_time,
            media_mime_type,
            media_size
        FROM messages
        WHERE data IS NOT NULL
        ORDER BY timestamp DESC
        LIMIT 1000
    """)

    with open('/cases/case-2024-001/analysis/whatsapp_messages.csv', 'w') as f:
        f.write("contact,direction,message,timestamp,media_type,media_size\n")
        for row in cursor.fetchall():
            f.write(','.join(str(x) for x in row) + '\n')

    conn.close()
    print("WhatsApp messages extracted successfully")
PYEOF

# Extract iOS iMessage/SMS from sms.db
python3 << 'PYEOF'
import sqlite3

db_path = "/cases/case-2024-001/mobile/ios_extraction/HomeDomain/Library/SMS/sms.db"

conn = sqlite3.connect(db_path)
cursor = conn.cursor()

cursor.execute("""
    SELECT
        h.id AS phone_number,
        CASE WHEN m.is_from_me = 1 THEN 'SENT' ELSE 'RECEIVED' END AS direction,
        m.text,
        datetime(m.date/1000000000 + 978307200, 'unixepoch') AS msg_time,
        m.service
    FROM message m
    JOIN handle h ON m.handle_id = h.ROWID
    ORDER BY m.date DESC
""")

with open('/cases/case-2024-001/analysis/imessage_sms.csv', 'w') as f:
    f.write("phone,direction,text,timestamp,service\n")
    for row in cursor.fetchall():
        f.write(','.join(str(x) for x in row) + '\n')

conn.close()
PYEOF
```

### Paso 5: Extraer datos de ubicación y generar informe

```bash
# Extract GPS data from photos
pip install pillow
python3 << 'PYEOF'
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
import os, json

def get_gps(exif_data):
    gps_info = {}
    for key, val in exif_data.items():
        decoded = GPSTAGS.get(key, key)
        gps_info[decoded] = val

    if 'GPSLatitude' in gps_info and 'GPSLongitude' in gps_info:
        lat = gps_info['GPSLatitude']
        lon = gps_info['GPSLongitude']
        lat_val = lat[0] + lat[1]/60 + lat[2]/3600
        lon_val = lon[0] + lon[1]/60 + lon[2]/3600
        if gps_info.get('GPSLatitudeRef') == 'S': lat_val = -lat_val
        if gps_info.get('GPSLongitudeRef') == 'W': lon_val = -lon_val
        return lat_val, lon_val
    return None

locations = []
photo_dir = "/cases/case-2024-001/mobile/ios_extraction/CameraRollDomain/Media/DCIM/"
for root, dirs, files in os.walk(photo_dir):
    for fname in files:
        if fname.lower().endswith(('.jpg', '.jpeg', '.heic')):
            try:
                img = Image.open(os.path.join(root, fname))
                exif = img._getexif()
                if exif and 34853 in exif:
                    coords = get_gps(exif[34853])
                    if coords:
                        locations.append({'file': fname, 'lat': coords[0], 'lon': coords[1]})
            except Exception:
                pass

with open('/cases/case-2024-001/analysis/photo_locations.json', 'w') as f:
    json.dump(locations, f, indent=2)
print(f"Found {len(locations)} geotagged photos")
PYEOF

# Extract location history from Google Location History (Android)
# File: /data/data/com.google.android.gms/databases/lbs.db
# or exported Google Takeout location data
```

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| Extracción lógica | Extrae datos de usuario accesibles mediante las API del dispositivo (contactos, mensajes, fotos) |
| Extracción de sistema de archivos | Acceso completo al sistema de archivos del dispositivo, incluidas las bases de datos de aplicaciones |
| Extracción física | Copia bit a bit del almacenamiento del dispositivo, incluidos datos eliminados y espacio no asignado |
| UFED | Universal Forensic Extraction Device: plataforma insignia de adquisición de Cellebrite |
| ADB | Android Debug Bridge para comunicarse con dispositivos Android |
| KnowledgeC | Base de datos de iOS que registra patrones detallados de uso de aplicaciones y del dispositivo |
| Bases de datos SQLite | Formato principal de almacenamiento de datos de aplicaciones móviles (mensajes, contactos, historial) |
| Checkm8 | Exploit de hardware para iOS que permite la extracción en dispositivos A5-A11 |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Cellebrite UFED | Plataforma comercial de adquisición y análisis de dispositivos móviles |
| Cellebrite Physical Analyzer | Análisis profundo de extracciones de dispositivos móviles |
| ALEAPP | Analizador y generador de informes de código abierto para artefactos de Android |
| iLEAPP | Analizador y generador de informes de código abierto para artefactos de iOS |
| libimobiledevice | Biblioteca de código abierto para comunicación con iOS |
| Magnet AXIOM | Plataforma comercial de forense móvil e informático |
| MEAT | Mobile Evidence Acquisition Toolkit |
| ADB | Android Debug Bridge para interacción con dispositivos y extracción de datos |

## Escenarios comunes

**Escenario 1: Investigación de comunicaciones delictivas**
Adquiere el dispositivo mediante extracción física con UFED, descifra las bases de datos de mensajería, extrae conversaciones de WhatsApp/Telegram/Signal, recupera mensajes eliminados desde archivos WAL, construye una línea temporal de comunicaciones y exporta los resultados para procesos legales.

**Escenario 2: Robo de datos por empleados mediante teléfono personal**
Realiza una extracción lógica con consentimiento del empleado, analiza datos de correo corporativo y aplicaciones de almacenamiento en la nube, busca capturas de pantalla de documentos confidenciales, revisa la actividad de aplicaciones de transferencia de archivos y examina el historial del navegador para detectar cargas a la nube.

**Escenario 3: Rastreo de ubicación de persona desaparecida**
Extrae datos de ubicación de Google Location History, analiza metadatos GPS en fotos, revisa el historial de conexiones Wi-Fi para obtener las últimas ubicaciones conocidas, comprueba aplicaciones de actividad física para patrones de movimiento y examina aplicaciones de mensajería para identificar las últimas comunicaciones.

**Escenario 4: Investigación de explotación infantil**
Realiza extracción física preservando todos los datos incluidos los eliminados, calcula hashes de todas las imágenes frente a las bases de datos NCMEC/ICSE, extrae registros de comunicaciones, recupera archivos multimedia eliminados del espacio no asignado y documenta meticulosamente la cadena de custodia para fines judiciales.

## Formato de salida

```
Mobile Forensics Summary:
  Device: Samsung Galaxy S23 Ultra (SM-S918B)
  OS: Android 14, One UI 6.0
  IMEI: 353456789012345
  Extraction: Physical (via Cellebrite UFED)
  Duration: 45 minutes

  Extracted Data:
    Contacts:       1,234
    Call Logs:       5,678
    SMS/MMS:         3,456
    WhatsApp Msgs:   12,345 (234 deleted, recovered)
    Telegram Msgs:   2,345
    Photos/Videos:   4,567 (345 geotagged)
    Browser History: 2,345 URLs
    WiFi Networks:   67 saved connections
    Installed Apps:  145

  Key Findings:
    - Deleted WhatsApp conversation with suspect recovered
    - 23 geotagged photos at crime scene location
    - Browser searches related to investigation subject
    - Signal app used during incident timeframe (encrypted, partial recovery)

  Reports:
    ALEAPP Report:   /analysis/aleapp_report/index.html
    Messages Export: /analysis/whatsapp_messages.csv
    Locations:       /analysis/photo_locations.json
```