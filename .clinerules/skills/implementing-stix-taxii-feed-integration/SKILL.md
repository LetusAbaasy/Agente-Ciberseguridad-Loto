---
name: implementacion-de-integracion-de-fuentes-stix-taxii
description: Implementa un consumidor y productor de fuentes de inteligencia de amenazas STIX 2.1/TAXII 2.1 en Python, cubriendo descubrimiento de servidores TAXII, consulta periódica de colecciones, análisis de paquetes STIX con la librería stix2 y despliegue de un servidor TAXII local con Medallion. Úsese al integrar una fuente CTI STIX/TAXII en un SIEM o TIP, escribir un cliente TAXII para consultar nuevos indicadores o configurar colecciones TAXII para intercambio de indicadores.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- inteligencia-de-amenazas
- cti
- ioc
- mitre-attack
- stix
- taxii
- integracion-de-fuentes
- oasis
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1591
- T1592
- T1593
- T1589
---

# Implementación de Integración de Fuentes STIX/TAXII

## Descripción general

STIX (Structured Threat Information eXpression) y TAXII (Trusted Automated eXchange of Intelligence Information) son estándares abiertos de OASIS para representar y transportar inteligencia de amenazas cibernéticas. Esta habilidad cubre la implementación de un consumidor y productor de fuentes STIX/TAXII 2.1 con Python, la configuración del descubrimiento de servidores TAXII, la gestión de colecciones, la consulta incremental de nueva inteligencia, el análisis de objetos STIX 2.1 y la integración de fuentes en plataformas SIEM y TIP.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de integración de fuentes STIX/TAXII en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Python 3.9+ con las librerías `taxii2-client`, `stix2` y `cti-taxii-client`
- Comprensión del modelo de datos STIX 2.1 (SDOs, SCOs, SROs)
- Comprensión del protocolo TAXII 2.1 (descubrimiento, API roots, colecciones)
- Acceso de red a servidores TAXII (MITRE ATT&CK TAXII, Anomali STAXX)
- Opcional: `medallion` para ejecutar un servidor TAXII 2.1 local

## Conceptos clave

### Arquitectura TAXII 2.1

TAXII define una API RESTful con tres tipos de servicio:
- **Discovery**: Devuelve información sobre las API roots disponibles
- **API Root**: Contiene colecciones y sirve como punto principal de interacción
- **Collection**: Agrupación lógica de objetos STIX accesible mediante GET/POST

### Modelo de Objetos STIX 2.1

Los objetos STIX se clasifican en:
- **SDOs (STIX Domain Objects)**: Indicator, Malware, Threat Actor, Campaign, Attack Pattern, Tool, Infrastructure, Vulnerability, Identity, Location, Note, Opinion, Report, Grouping
- **SCOs (STIX Cyber Observables)**: IPv4-Addr, Domain-Name, URL, File, Email-Addr, Process, Network-Traffic, Artifact
- **SROs (STIX Relationship Objects)**: Relationship, Sighting
- **Meta Objects**: Marking Definition (TLP), Language Content, Extension Definition

### Paquete STIX (Bundle)

Un *Bundle* es una colección de objetos STIX transmitidos juntos. Los paquetes tienen un ID único y contienen una lista de objetos. Las colecciones TAXII sirven paquetes en respuesta a solicitudes GET.

## Flujo de trabajo

### Paso 1: Descubrimiento de Servidor TAXII

```python
from taxii2client.v21 import Server, Collection, as_pages

# Connect to MITRE ATT&CK TAXII server
server = Server("https://cti-taxii.mitre.org/taxii2/", user="", password="")

print(f"Title: {server.title}")
print(f"Description: {server.description}")

# List API roots
for api_root in server.api_roots:
    print(f"\nAPI Root: {api_root.title}")
    print(f"  URL: {api_root.url}")

    # List collections
    for collection in api_root.collections:
        print(f"  Collection: {collection.title} (ID: {collection.id})")
        print(f"    Can Read: {collection.can_read}")
        print(f"    Can Write: {collection.can_write}")
```

### Paso 2: Obtener Objetos STIX desde una Colección

```python
from taxii2client.v21 import Collection, as_pages
import json

# Connect to Enterprise ATT&CK collection
ENTERPRISE_ATTACK_ID = "95ecc380-afe9-11e4-9b6c-751b66dd541e"
collection = Collection(
    f"https://cti-taxii.mitre.org/stix/collections/{ENTERPRISE_ATTACK_ID}/",
    user="",
    password="",
)

print(f"Collection: {collection.title}")

# Fetch all objects (paginated)
all_objects = []
for envelope in as_pages(collection.get_objects, per_request=50):
    objects = envelope.get("objects", [])
    all_objects.extend(objects)
    print(f"  Fetched {len(objects)} objects (total: {len(all_objects)})")

print(f"\nTotal objects retrieved: {len(all_objects)}")

# Categorize by type
type_counts = {}
for obj in all_objects:
    obj_type = obj.get("type", "unknown")
    type_counts[obj_type] = type_counts.get(obj_type, 0) + 1

for obj_type, count in sorted(type_counts.items()):
    print(f"  {obj_type}: {count}")
```

### Paso 3: Analizar Objetos STIX 2.1 con la Librería stix2

```python
from stix2 import parse, Filter, MemoryStore

# Load objects into a MemoryStore for querying
store = MemoryStore(stix_data=all_objects)

# Query for all indicators
indicators = store.query([Filter("type", "=", "indicator")])
print(f"Indicators: {len(indicators)}")

for ind in indicators[:5]:
    print(f"  {ind.name}: {ind.pattern}")

# Query for malware
malware_list = store.query([Filter("type", "=", "malware")])
print(f"\nMalware families: {len(malware_list)}")

# Query for threat actors
actors = store.query([Filter("type", "=", "intrusion-set")])
print(f"Threat actors: {len(actors)}")

# Find relationships for a specific object
def get_related(store, source_id):
    relationships = store.query([
        Filter("type", "=", "relationship"),
        Filter("source_ref", "=", source_id),
    ])
    return relationships

# Example: Get all techniques used by APT28
apt28 = store.query([
    Filter("type", "=", "intrusion-set"),
    Filter("name", "=", "APT28"),
])
if apt28:
    rels = get_related(store, apt28[0].id)
    for rel in rels:
        target = store.get(rel.target_ref)
        if target:
            print(f"  {rel.relationship_type} -> {target.name} ({target.type})")
```

### Paso 4: Implementar un Consumidor TAXII Personalizado

```python
from taxii2client.v21 import Collection, as_pages
from stix2 import parse, Bundle
from datetime import datetime, timedelta
import json

class TAXIIConsumer:
    """Consume STIX/TAXII 2.1 feeds and extract IOCs."""

    def __init__(self, collection_url, user="", password=""):
        self.collection = Collection(collection_url, user=user, password=password)
        self.last_poll = None

    def poll_new_objects(self, added_after=None):
        """Poll for objects added after a specific timestamp."""
        if added_after is None:
            added_after = (
                self.last_poll or
                (datetime.utcnow() - timedelta(days=1)).strftime(
                    "%Y-%m-%dT%H:%M:%S.000Z"
                )
            )

        all_objects = []
        kwargs = {"added_after": added_after}

        for envelope in as_pages(
            self.collection.get_objects, per_request=100, **kwargs
        ):
            objects = envelope.get("objects", [])
            all_objects.extend(objects)

        self.last_poll = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")
        return all_objects

    def extract_indicators(self, objects):
        """Extract actionable indicators from STIX objects."""
        indicators = []
        for obj in objects:
            if obj.get("type") == "indicator":
                indicators.append({
                    "id": obj.get("id"),
                    "name": obj.get("name", ""),
                    "pattern": obj.get("pattern", ""),
                    "pattern_type": obj.get("pattern_type", ""),
                    "valid_from": obj.get("valid_from", ""),
                    "valid_until": obj.get("valid_until", ""),
                    "indicator_types": obj.get("indicator_types", []),
                    "confidence": obj.get("confidence", 0),
                    "labels": obj.get("labels", []),
                })
        return indicators

    def extract_observables(self, objects):
        """Extract STIX Cyber Observables."""
        observables = []
        observable_types = {
            "ipv4-addr", "ipv6-addr", "domain-name", "url",
            "file", "email-addr", "network-traffic",
        }
        for obj in objects:
            if obj.get("type") in observable_types:
                observables.append({
                    "type": obj["type"],
                    "value": obj.get("value", ""),
                    "id": obj.get("id"),
                })
        return observables


# Usage
consumer = TAXIIConsumer(
    f"https://cti-taxii.mitre.org/stix/collections/{ENTERPRISE_ATTACK_ID}/"
)
new_objects = consumer.poll_new_objects()
indicators = consumer.extract_indicators(new_objects)
print(f"New indicators: {len(indicators)}")
```

### Paso 5: Configurar un Servidor TAXII Local con Medallion

```python
# medallion configuration (medallion.conf)
TAXII_CONFIG = {
    "backend": {
        "module_class": "MemoryBackend",
    },
    "users": {
        "admin": "admin_password",
        "readonly": "readonly_password",
    },
    "taxii": {
        "max_content_length": 10485760,
    },
}

# Run medallion server:
# pip install medallion
# python -m medallion --config medallion.conf --port 5000

# Add objects to local TAXII server
import requests

def push_to_taxii(server_url, collection_id, stix_bundle, user, password):
    """Push STIX bundle to a TAXII 2.1 collection."""
    url = f"{server_url}/collections/{collection_id}/objects/"
    headers = {
        "Content-Type": "application/stix+json;version=2.1",
        "Accept": "application/taxii+json;version=2.1",
    }
    response = requests.post(
        url,
        json=stix_bundle,
        headers=headers,
        auth=(user, password),
        timeout=30,
    )
    return response.json()
```

## Criterios de validación

- El descubrimiento del servidor TAXII devuelve API roots y colecciones válidas
- Los objetos STIX se obtienen y analizan correctamente desde colecciones TAXII
- Los indicadores se extraen con patrones STIX válidos
- La paginación se gestiona correctamente en colecciones grandes
- El consumidor rastrea el estado de consulta para actualizaciones incrementales
- El servidor TAXII local acepta y sirve paquetes STIX

## Referencias

- [Especificación STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html)
- [Especificación TAXII 2.1](https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html)
- [taxii2-client en PyPI](https://pypi.org/project/taxii2-client/)
- [Librería Python stix2](https://stix2.readthedocs.io/)
- [Servidor TAXII de MITRE ATT&CK](https://cti-taxii.mitre.org/taxii2/)
- [Servidor TAXII Medallion](https://github.com/oasis-open/cti-taxii-server)
