---`r`n---
name: building-threat-intelligence-feed-integration
description: 'Construye pipelines de integración automatizada de feeds de inteligencia de amenazas que conectan feeds STIX/TAXII, inteligencia de amenazas de código abierto y plataformas comerciales de TI en SIEM y herramientas de seguridad para coincidencias en tiempo real de IOCs y alertas. Use cuando los equipos SOC necesiten operacionalizar la inteligencia de amenazas automatizando la ingestión de feeds, normalización, puntuación y distribución a sistemas de detección.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- threat-intelligence
- stix
- taxii
- misp
- feeds
- ioc
- siem-integration
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1071
- T1105
- T1588.001
---`r`n# Construcción de Integración de Feeds de Inteligencia de Amenazas

## Cuándo Usar

Use esta habilidad cuando:
- Los equipos SOC necesiten la ingestión automatizada de feeds de inteligencia de amenazas en plataformas SIEM
- Varios orígenes de TI requieran normalización a un formato común (STIX 2.1)
- Sistemas de detección necesiten coincidencias en tiempo real de IOCs contra telemetría de red y endpoint
- Los procesos de evaluación de calidad y deduplicación de feeds de TI necesiten establecerse

**No use** para búsquedas manuales de IOCs — utilice herramientas de enriquecimiento dedicadas (VirusTotal, AbuseIPDB) para consultas ad hoc.

## Requisitos Previos

- Instancia MISP o Plataforma de Inteligencia de Amenazas (TIP) para la agregación de feeds
- Biblioteca cliente STIX/TAXII (`taxii2-client`, `stix2` paquetes Python)
- Plataforma SIEM (Splunk ES, Elastic Security o Sentinel) con marco de TI configurado
- Claves API para feeds comerciales y de código abierto (AlienVault OTX, Abuse.ch, CISA AIS)
- Python 3.8+ para la automatización del procesamiento de feeds

## Flujo de Trabajo

### Paso 1: Identificar y Catalogar Fuentes de Inteligencia

Mapee los feeds disponibles por tipo, formato y frecuencia de actualización:

| Fuente de Feed | Formato | Tipos de IOC | Frecuencia de Actualización | Costo |
|---------------|---------|-------------|---------------------------|-------|
| AlienVault OTX | STIX/JSON | IP, Dominio, Hash, URL | En tiempo real | Gratuito |
| Abuse.ch URLhaus | CSV/JSON | URL, Dominio | Cada 5 minutos | Gratuito |
| Abuse.ch MalwareBazaar | API JSON | Hash de archivo | En tiempo real | Gratuito |
| CISA AIS | STIX/TAXII 2.1 | Todos los tipos | Diario | Gratuito (Gobierno de EE.UU.) |
| CrowdStrike Intel | STIX/JSON | Todos los tipos + TTP del actor | En tiempo real | Comercial |
| Mandiant Advantage | STIX 2.1 | Todos los tipos + Informes | En tiempo real | Comercial |

### Paso 2: Ingestar Feeds STIX/TAXII

Conecte a un servidor TAXII 2.1 y descargue indicadores:

```python
from taxii2client.v21 import Server, Collection
from stix2 import parse

# Connect to TAXII server (example: CISA AIS)
server = Server(
    "https://taxii.cisa.gov/taxii2/",
    user="your_username",
    password="your_password"
)

# List available collections
for api_root in server.api_roots:
    print(f"API Root: {api_root.title}")
    for collection in api_root.collections:
        print(f"  Collection: {collection.title} (ID: {collection.id})")

# Fetch indicators from a collection
collection = Collection(
    "https://taxii.cisa.gov/taxii2/collections/COLLECTION_ID/",
    user="your_username",
    password="your_password"
)

# Get indicators added in last 24 hours
from datetime import datetime, timedelta
added_after = (datetime.utcnow() - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

response = collection.get_objects(added_after=added_after, type=["indicator"])
for obj in response.get("objects", []):
    indicator = parse(obj)
    print(f"Type: {indicator.type}")
    print(f"Pattern: {indicator.pattern}")
    print(f"Valid Until: {indicator.valid_until}")
    print(f"Confidence: {indicator.confidence}")
    print("---")
```

### Paso 3: Ingestar Feeds de Código Abierto

**Feed Abuse.ch URLhaus:**

```python
import requests
import csv
from io import StringIO

# Download URLhaus recent URLs
response = requests.get("https://urlhaus.abuse.ch/downloads/csv_recent/")
reader = csv.reader(StringIO(response.text), delimiter=',')

indicators = []
for row in reader:
    if row[0].startswith("#"):
        continue
    indicators.append({
        "id": row[0],
        "dateadded": row[1],
        "url": row[2],
        "url_status": row[3],
        "threat": row[5],
        "tags": row[6]
    })

print(f"Ingested {len(indicators)} URLs from URLhaus")

# Filter for active threats only
active = [i for i in indicators if i["url_status"] == "online"]
print(f"Active threats: {len(active)}")
```

**Feed AlienVault OTX Pulse:**

```python
from OTXv2 import OTXv2, IndicatorTypes

otx = OTXv2("YOUR_OTX_API_KEY")

# Get subscribed pulses (last 24 hours)
pulses = otx.getall(modified_since="2024-03-14T00:00:00")

for pulse in pulses:
    print(f"Pulse: {pulse['name']}")
    print(f"Tags: {pulse['tags']}")
    for indicator in pulse["indicators"]:
        print(f"  IOC: {indicator['indicator']} ({indicator['type']})")
```

**Feed Abuse.ch Feodo Tracker (IPs C2):**

```python
response = requests.get("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json")
c2_data = response.json()

for entry in c2_data:
    print(f"IP: {entry['ip_address']}:{entry['port']}")
    print(f"Malware: {entry['malware']}")
    print(f"First Seen: {entry['first_seen']}")
    print(f"Last Online: {entry['last_online']}")
```

### Paso 4: Normalizar y Deduplicar

Convierta todos los feeds al formato STIX 2.1 para estandarización:

```python
from stix2 import Indicator, Bundle
import hashlib

def create_stix_indicator(ioc_value, ioc_type, source, confidence=50):
    """Convert raw IOC to STIX 2.1 indicator"""
    pattern_map = {
        "ipv4": f"[ipv4-addr:value = '{ioc_value}']",
        "domain": f"[domain-name:value = '{ioc_value}']",
        "url": f"[url:value = '{ioc_value}']",
        "sha256": f"[file:hashes.'SHA-256' = '{ioc_value}']",
        "md5": f"[file:hashes.MD5 = '{ioc_value}']",
    }

    return Indicator(
        name=f"{ioc_type}: {ioc_value}",
        pattern=pattern_map[ioc_type],
        pattern_type="stix",
        valid_from="2024-03-15T00:00:00Z",
        confidence=confidence,
        labels=[source],
        custom_properties={"x_source_feed": source}
    )

# Deduplicate across sources
seen_iocs = set()
unique_indicators = []

for ioc in all_collected_iocs:
    ioc_hash = hashlib.sha256(f"{ioc['type']}:{ioc['value']}".encode()).hexdigest()
    if ioc_hash not in seen_iocs:
        seen_iocs.add(ioc_hash)
        unique_indicators.append(
            create_stix_indicator(ioc["value"], ioc["type"], ioc["source"])
        )

bundle = Bundle(objects=unique_indicators)
print(f"Unique indicators: {len(unique_indicators)}")
```

### Paso 5: Enviar a Marco de Inteligencia de Amenazas del SIEM

**Enviar a Splunk ES Threat Intelligence:**

```python
import requests

splunk_url = "https://splunk.company.com:8089"
headers = {"Authorization": f"Bearer {splunk_token}"}

for indicator in unique_indicators:
    # Extract IOC value from STIX pattern
    ioc_value = indicator.pattern.split("'")[1]

    # Upload to Splunk ES threat intel collection
    data = {
        "ip": ioc_value,
        "description": indicator.name,
        "weight": indicator.confidence // 10,
        "threat_key": indicator.id,
        "source_feed": indicator.get("x_source_feed", "unknown")
    }

    requests.post(
        f"{splunk_url}/services/data/threat_intel/item/ip_intel",
        headers=headers, data=data,
        verify=not os.environ.get("SKIP_TLS_VERIFY", "").lower() == "true",  # Set SKIP_TLS_VERIFY=true for self-signed certs in lab environments
    )
```

**Enviar a MISP para gestión centralizada:**

```python
from pymisp import PyMISP, MISPEvent, MISPAttribute

misp = PyMISP("https://misp.company.com", "YOUR_MISP_API_KEY")

# Create event for feed batch
event = MISPEvent()
event.info = f"TI Feed Import - {datetime.now().strftime('%Y-%m-%d')}"
event.threat_level_id = 2  # Medium
event.analysis = 2  # Completed

# Add indicators as attributes
for ioc in unique_indicators:
    attr = MISPAttribute()
    attr.type = "ip-dst" if "ipv4" in ioc.pattern else "domain"
    attr.value = ioc.pattern.split("'")[1]
    attr.to_ids = True
    attr.comment = f"Source: {ioc.get('x_source_feed', 'mixed')}"
    event.add_attribute(**attr)

result = misp.add_event(event)
print(f"MISP Event created: {result['Event']['id']}")
```

### Paso 6: Monitorear Salud y Calidad de los Feeds

Rastree métricas de efectividad del feed:

```spl
index=threat_intel sourcetype="threat_intel_manager"
| stats count AS total_iocs,
        dc(threat_key) AS unique_iocs,
        dc(source_feed) AS feed_count
  by source_feed
| join source_feed [
    search index=notable source="Threat Intelligence"
    | stats count AS matches by source_feed
  ]
| eval match_rate = round(matches / unique_iocs * 100, 2)
| sort - match_rate
| table source_feed, unique_iocs, matches, match_rate
```

## Conceptos Clave

| Término | Definición |
|---------|-----------|
| **STIX 2.1** | Expresión Estructurada de Amenazas — formato JSON estandarizado para compartir objetos de inteligencia de amenazas |
| **TAXII** | Protocolo confiable de intercambio automatizado de indicadores — transporte para compartir datos STIX mediante API REST |
| **TIP** | Plataforma de Inteligencia de Amenazas — sistema centralizado para aglomerar, puntuar y distribuir inteligencia de amenazas |
| **Puntuación de IOC** | Proceso de asignar valores de confianza a indicadores basados en la fiabilidad de la fuente y corroboración |
| **Deduplicación de Feeds** | Eliminación de IOCs duplicados entre múltiples fuentes mientras se conserva atribución multi-fuente |
| **Vida útil del IOC** | Política de tiempo a vivir para eliminar indicadores envejecidos (IP: 30 días, Dominio: 90 días, Hash: 1 año) |

## Herramientas y Sistemas

- **MISP**: Plataforma de código abierto de inteligencia de amenazas para agregación, correlación y compartir feeds
- **AlienVault OTX**: Plataforma gratuita de intercambio de inteligencia de amenazas con feeds pulsantes comunitarios
- **Abuse.ch**: Suite de feeds gratuitos de amenazas (URLhaus, MalwareBazaar, Feodo Tracker, ThreatFox)
- **OpenCTI**: Plataforma abierta de inteligencia cibernética que soporta almacenamiento nativo STIX 2.1
- **Cliente TAXII2**: Biblioteca Python para conectarse a servidores STIX/TAXII 2.1 para recuperación automatizada de indicadores

## Escenarios Comunes

- **Incorporación de Nuevo Feed**: Evaluar calidad del feed, mapear campos a STIX y configurar pipeline de ingestión automatizado
- **Distribución Multi-SIEM**: Enviar IOCs normalizados desde MISP simultáneamente a Splunk, Elastic y Sentinel
- **Reducción de Falsos Positivos**: Puntuar IOCs por conteo de fuentes y antigüedad, eliminar automáticamente indicadores obsoletos
- **Auditoría de Calidad del Feed**: Comparar tasas de coincidencia en detección entre feeds para identificar fuentes más valiosas
- **Compartir IOC de Incidentes**: Empacar IOCs de investigación como bundle STIX y compartir con ISACs mediante TAXII

## Formato de Salida

```
THREAT INTEL FEED STATUS â€” Daily Report
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
Date:         2024-03-15
Total IOCs:   45,892 active indicators

Feed Health:
  Feed                  IOCs    Matches  Match Rate  Status
  Abuse.ch URLhaus      12,340  47       0.38%       HEALTHY
  AlienVault OTX        18,567  23       0.12%       HEALTHY
  Abuse.ch Feodo        1,203   12       1.00%       HEALTHY
  CISA AIS              8,945   8        0.09%       HEALTHY
  CrowdStrike Intel     4,837   31       0.64%       HEALTHY

Actions Today:
  New IOCs ingested:    1,247
  IOCs expired:         892
  Duplicates removed:   156
  SIEM matches:         121 notable events generated
  False positives:      3 (CDN IPs removed from feed)
```