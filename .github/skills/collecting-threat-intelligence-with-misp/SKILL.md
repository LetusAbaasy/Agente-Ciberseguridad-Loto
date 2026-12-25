---`r`n---
name: recopilacion-de-inteligencia-de-peligro-con-misp
description: Implementar MISP, configurar flujos de amenazas (comunidad MISP, texto libre, TAXII, CSV), y utilizar la API PyMISP para obtener, agregar y buscar eventos e indicadores de compromiso programáticamente, construyendo pipelines automatizados que agregan indicadores desde fuentes comunitarias y comerciales. Utilizar cuando se requiera recopilar, almacenar o correlacionar IOCs e inteligencia de amenazas, o al scriptear la ingestión en MISP mediante PyMISP.
domain: ciberseguridad
subdomain: inteligencia-de-peligro
tags:
- inteligencia-de-peligro
- cti
- ioc
- mitre-attack
- stix
- misp
- taxii
- compartimiento-de-peligros
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1071.001
- T1588.001
- T1583.001
- T1566.001
- T1587.001
---`r`n# Recopilación de Inteligencia de Peligro con MISP

## Visión general

MISP (Plataforma Abierta para el Compartimiento de Información sobre Malware) es una plataforma de inteligencia de amenazas de código abierto para recopilar, compartir, almacenar y correlacionar Indicadores de Compromiso (IOCs) de ataques dirigidos, información de inteligencia de amenazas, fraude financiero, vulnerabilidades o información contra el terrorismo. Esta habilidad cubre la implementación de MISP, la configuración de flujos de amenazas, el uso de la API PyMISP para acceso programático, y la construcción de pipelines automatizados que agregan IOCs desde múltiples fuentes comunitarias y comerciales.

## Cuándo utilizar

- Cuando se gestionen operaciones de seguridad que requieran recopilar inteligencia de amenazas con MISP
- Cuando se mejore la madurez del programa de seguridad y los procesos operativos
- Cuando se establezcan procedimientos estandarizados para flujos de trabajo del equipo de seguridad
- Cuando se integren datos de inteligencia de amenazas o vulnerabilidades en las operaciones

## Requisitos previos

- Python 3.9+ con la biblioteca `pymisp` instalada
- Docker y Docker Compose para desplegar MISP
- Conocimiento de los protocolos STIX 2.1 y TAXII 2.1
- Familiaridad con tipos de IOC: hashes, direcciones IP, dominios, URLs, direcciones de correo electrónico
- Acceso de red a flujos de la comunidad MISP (circl.lu, botvrij.eu)

## Conceptos clave

### Arquitectura de MISP

MISP opera sobre un modelo basado en eventos donde la inteligencia de amenazas se organiza en eventos que contienen atributos (IOCs), objetos (agrupaciones estructuradas de atributos), galaxias (clusters de actores maliciosos/malware vinculados a MITRE ATT&CK) y etiquetas para clasificación. La sincronización entre instancias MISP utiliza un modelo pull/push sobre HTTPS con autenticación mediante clave API.

### Tipos de Flujos

- **Flujos nativos de MISP**: Flujos JSON/CSV desde la comunidad MISP (CIRCL OSINT, botvrij.eu)
- **Flujos de texto libre**: Flujos de texto no estructurado parseados para IOCs (abuse.ch, Feodo Tracker)
- **Flujos TAXII**: Flujos compatibles con STIX/TAXII 2.1 desde fuentes comerciales y gubernamentales
- **Flujos CSV**: Flujos estructurados en formato CSV con mapeo de columnas configurable

### API PyMISP

PyMISP es la biblioteca oficial para acceder a plataformas MISP mediante su API REST. Soporta obtener eventos, agregar/actualizar eventos y atributos, subir muestras y buscar en todo el conjunto de datos de MISP. La autenticación utiliza una clave API pasada en la cabecera `Authorization`.

## Flujo de trabajo

### Paso 1: Desplegar MISP con Docker

```bash
git clone https://github.com/MISP/misp-docker.git
cd misp-docker
cp template.env .env
# Edit .env to set MISP_BASEURL, MISP_ADMIN_EMAIL, MISP_ADMIN_PASSPHRASE
docker compose up -d
```

### Paso 2: Configurar Flujos por Defecto

Habilitar flujos nativos de MISP mediante la interfaz web o API:

```python
from pymisp import PyMISP

misp = PyMISP('https://misp.local', 'YOUR_API_KEY', ssl=False)

# List available feeds
feeds = misp.feeds()
for feed in feeds:
    print(f"{feed['Feed']['id']}: {feed['Feed']['name']} - Enabled: {feed['Feed']['enabled']}")

# Enable CIRCL OSINT Feed
misp.enable_feed(feed_id=1)
misp.cache_feed(feed_id=1)
misp.fetch_feed(feed_id=1)
```

### Paso 3: Agregar Flujos de Amenaza Personalizados

```python
# Add abuse.ch URLhaus feed
feed_data = {
    'name': 'URLhaus Recent URLs',
    'provider': 'abuse.ch',
    'url': 'https://urlhaus.abuse.ch/downloads/csv_recent/',
    'source_format': 'csv',
    'input_source': 'network',
    'publish': False,
    'enabled': True,
    'headers': '',
    'distribution': 0,
    'sharing_group_id': 0,
    'tag_id': 0,
    'default': False,
    'lookup_visible': True
}
result = misp.add_feed(feed_data)
print(f"Feed added: {result}")
```

### Paso 4: Búsqueda y Recuperación Programática de Eventos

```python
from pymisp import PyMISP, MISPEvent
from datetime import datetime, timedelta

misp = PyMISP('https://misp.local', 'YOUR_API_KEY', ssl=False)

# Search for events from the last 7 days
result = misp.search(
    controller='events',
    date_from=(datetime.now() - timedelta(days=7)).strftime('%Y-%m-%d'),
    type_attribute='ip-dst',
    to_ids=True,
    pythonify=True
)

for event in result:
    print(f"Event {event.id}: {event.info}")
    for attr in event.attributes:
        if attr.type == 'ip-dst' and attr.to_ids:
            print(f"  IOC: {attr.value} (category: {attr.category})")
```

### Paso 5: Exportar IOCs para Herramientas Posteriores

```python
# Export as STIX 2.1 bundle
stix_output = misp.search(
    controller='events',
    return_format='stix2',
    tags=['tlp:white'],
    published=True
)

# Export IDS-flagged attributes as Suricata rules
suricata_rules = misp.search(
    controller='attributes',
    return_format='suricata',
    to_ids=True,
    type_attribute=['ip-dst', 'domain', 'url']
)

# Export as CSV for SIEM ingestion
csv_output = misp.search(
    controller='attributes',
    return_format='csv',
    type_attribute='ip-dst',
    to_ids=True
)
```

## Criterios de validación

- La instancia MISP está desplegada y accesible mediante HTTPS
- Al menos tres flujos comunitarios están habilitados y recuperando datos con éxito
- El script PyMISP puede autenticarse, buscar eventos y recuperar IOCs
- Los eventos contienen atributos correctamente etiquetados y categorizados
- La exportación a STIX 2.1 produce paquetes válidos de STIX
- El flujo automático de obtención de flujos se ejecuta según programación (cron o planificador de MISP)

## Referencias

- [Sitio oficial del proyecto MISP](https://www.misp-project.org/)
- [Documentación de PyMISP](https://pymisp.readthedocs.io/)
- [Repositorio GitHub de MISP](https://github.com/MISP/MISP)
- [Especificación OpenAPI de MISP](https://www.misp-project.org/openapi/)
- [Flujo OSINT CIRCL](https://www.circl.lu/doc/misp/feed-osint/)