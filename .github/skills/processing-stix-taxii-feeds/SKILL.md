---
name: procesamiento-fuentes-stix-taxii
description: 'Procesa paquetes de inteligencia de amenazas STIX 2.1 entregados a través
  de servidores TAXII 2.1, normalizando objetos a esquemas nativos de plataforma y
  enrutándolos hacia los sistemas consumidores adecuados. Úsese al incorporar nuevos puntos
  de enlace de colecciones TAXII, automatizar el intercambio bidireccional de inteligencia
  con ISAC o construir validación de pipelines para paquetes STIX malformados. Se activa
  para solicitudes relacionadas con OASIS STIX, configuración de servidores TAXII, MISP
  TAXII o integraciones de fuentes con Cortex XSOAR.

  '
domain: cybersecurity
subdomain: threat-intelligence
tags:
- STIX-2.1
- TAXII-2.1
- OASIS
- MISP
- CTI
- IOC
- inteligencia-amenazas
- NIST-SP-800-150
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
# Procesamiento de fuentes STIX/TAXII

## Cuándo usar

Use esta habilidad cuando:
- Incorpore una nueva colección TAXII 2.1 desde una fuente gubernamental (CISA AIS, FS-ISAC) o proveedor comercial
- Valide que los paquetes STIX ingeridos cumplan con la especificación OASIS STIX 2.1 antes de importarlos
- Construya pipelines automatizados que analicen objetos de relación STIX para reconstruir el contexto de campaña

**No usar** esta habilidad para formatos de fuentes propietarias de proveedores (JSON de Recorded Future, listas de IOC de CrowdStrike) que requieran analizadores específicos del proveedor en lugar de procesamiento STIX.

## Prerrequisitos

- Python 3.9+ con la biblioteca `stix2` (`pip install stix2`) y la biblioteca `taxii2-client`
- Acceso de red al punto de enlace del servidor TAXII 2.1 con credenciales válidas
- TIP o SIEM de destino con API de importación (MISP, OpenCTI o Splunk ES)

## Flujo de trabajo

### Paso 1: Descubrir colecciones del servidor TAXII

```python
from taxii2client.v21 import Server, as_pages

server = Server("https://cti.example.com/taxii/",
                user="apiuser", password="apikey")
api_root = server.api_roots[0]
for collection in api_root.collections:
    print(collection.id, collection.title, collection.can_read)
```

Seleccione colecciones relevantes para su perfil de amenazas. CISA AIS proporciona colecciones segmentadas por sector (financiero, energía, salud).

### Paso 2: Obtener paquetes STIX con paginación

```python
from taxii2client.v21 import Collection
from datetime import datetime, timedelta, timezone

collection = Collection(
    "https://cti.example.com/taxii/api1/collections/<id>/objects/",
    user="apiuser", password="apikey")

# Fetch only objects added in the last 24 hours
added_after = datetime.now(timezone.utc) - timedelta(hours=24)
for bundle_page in as_pages(collection.get_objects,
                             added_after=added_after, per_request=100):
    process_bundle(bundle_page)
```

### Paso 3: Analizar y validar objetos STIX

```python
import stix2

def process_bundle(bundle_dict):
    bundle = stix2.parse(bundle_dict, allow_custom=True)
    for obj in bundle.objects:
        if obj.type == "indicator":
            validate_indicator(obj)
        elif obj.type == "threat-actor":
            upsert_threat_actor(obj)
        elif obj.type == "relationship":
            link_objects(obj)

def validate_indicator(indicator):
    required = ["id", "type", "spec_version", "created",
                "modified", "pattern", "pattern_type", "valid_from"]
    for field in required:
        if not hasattr(indicator, field):
            raise ValueError(f"Missing required field: {field}")
    # Check confidence range
    if hasattr(indicator, "confidence"):
        assert 0 <= indicator.confidence <= 100
```

### Paso 4: Enrutar objetos a plataformas consumidoras

Asigne los tipos de objetos STIX a los sistemas de destino:
- Objetos `indicator` → Tablas de búsqueda de SIEM y listas de bloqueo de firewall
- Objetos `malware` → Biblioteca de inteligencia de amenazas del EDR
- Objetos `threat-actor` / `campaign` → TIP para contexto del analista
- Objetos `course-of-action` → Wiki del equipo de seguridad o disparadores de *playbooks* SOAR

Utilice definiciones de marcado TLP para hacer cumplir las restricciones de compartición:
```python
for marking in obj.get("object_marking_refs", []):
    if "tlp-red" in marking:
        route_to_restricted_platform_only(obj)
```

### Paso 5: Publicar de vuelta en TAXII (intercambio bidireccional)

```python
# Add validated local intelligence back to shared collection
new_indicator = stix2.Indicator(
    name="Malicious C2 Domain",
    pattern="[domain-name:value = 'evil-c2.example.com']",
    pattern_type="stix",
    valid_from="2025-01-15T00:00:00Z",
    confidence=80,
    labels=["malicious-activity"],
    object_marking_refs=["marking-definition--34098fce-860f-479c-ae..."]  # TLP:GREEN
)
collection.add_objects(stix2.Bundle(new_indicator))
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Paquete STIX (Bundle)** | Objeto contenedor de nivel superior de STIX (`type: "bundle"`) que alberga cualquier cantidad de objetos de dominio STIX (SDO) y objetos de relación STIX (SRO) |
| **SDO** | STIX Domain Object: tipos centrales de inteligencia: `indicator`, `threat-actor`, `malware`, `campaign`, `attack-pattern`, `course-of-action` |
| **SRO** | STIX Relationship Object: vincula dos SDO con una relación etiquetada (p. ej., "uses", "attributed-to", "indicates") |
| **Lenguaje de patrones** | Sintaxis de patrones STIX para condiciones de indicadores: `[network-traffic:dst_port = 443 AND ipv4-addr:value = '10.0.0.1']` |
| **Definición de marcado** | Objeto STIX que codifica TLP o restricciones de declaración sobre el intercambio de inteligencia |
| **added_after** | Parámetro de filtro TAXII 2.1 (marca de tiempo RFC 3339) para sondeo incremental de objetos nuevos |

## Herramientas y sistemas

- **stix2 (Python)**: Biblioteca oficial de OASIS en Python para crear, analizar y validar objetos STIX 2.0/2.1
- **taxii2-client (Python)**: Biblioteca cliente para descubrimiento de servidores TAXII 2.0/2.1, enumeración de colecciones y recuperación de objetos
- **MISP**: TIP de código abierto con servidor y cliente nativos TAXII 2.1; complemento MISP-TAXII-Server para publicar eventos MISP
- **OpenCTI**: Plataforma CTI con conector TAXII 2.1 integrado; admite importación/exportación STIX 2.1 de forma nativa
- **Cabby**: Cliente heredado de Python TAXII 1.x para fuentes gubernamentales antiguas que aún usan TAXII 1.1

## Errores frecuentes

- **Ignorar el campo `spec_version`**: STIX 2.0 y 2.1 tienen esquemas incompatibles (2.1 añade `confidence` y `object_marking_refs` a nivel de paquete). Verifique siempre `spec_version` antes de analizar.
- **Sin manejo de paginación**: Los servidores TAXII limitan las respuestas a entre 100 y 1.000 objetos por solicitud. Omitir la paginación (mediante la cabecera de enlace `next`) provoca pérdida silenciosa de datos.
- **Desfase de reloj en `added_after`**: La desalineación horaria entre servidor y cliente provoca objetos perdidos en los límites de intervalo. Utilice UTC exclusivamente y agregue ventanas de solapamiento de 5 minutos.
- **Almacenar blobs STIX sin indexar**: Almacenar paquetes como JSON opaco impide consultar por tipo de indicador o campaña. Analice e inserte en una base de datos relacional o de grafos.
- **Compartir contenido TLP:RED inadvertidamente**: Los pipelines automatizados deben filtrar las definiciones de marcado antes de enrutar hacia cualquier plataforma compartida o SIEM con amplio acceso para analistas.