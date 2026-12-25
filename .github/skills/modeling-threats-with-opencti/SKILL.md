---
name: modelar-amenazas-con-opencti
description: Despliega OpenCTI (Filigran) mediante Docker Compose y utiliza el cliente
  Python pycti para modelar actores de amenazas, conjuntos de intrusión, campañas
  e indicadores como un grafo de conocimiento STIX 2.1 con relaciones (uses, attributed-to,
  targets). Úsalo al construir una base de conocimiento centralizada de inteligencia
  de amenazas, correlacionar IOC de múltiples feeds en un único grafo de adversarios
  o producir paquetes STIX para ingeniería de detección.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- opencti
- inteligencia-de-amenazas
- stix2
- pycti
- grafo-de-conocimiento
- modelado-de-amenazas
- mitre-attack
- cti
nist_csf:
- ID.RA-03
mitre_attack:
- T1589
---

# Modelado de amenazas con OpenCTI

## Descripción general

OpenCTI (Open Cyber Threat Intelligence) es una plataforma de inteligencia de amenazas de código abierto desarrollada por **Filigran** que permite a los analistas almacenar, organizar, visualizar y compartir inteligencia estructurada sobre ciberamenazas como un grafo de conocimiento. Cada objeto —actores de amenazas, conjuntos de intrusión, campañas, patrones de ataque, malware, indicadores, observables y vulnerabilidades— se modela con el estándar **STIX 2.1**, y las relaciones entre ellos (`uses`, `attributed-to`, `targets`, `indicates`) forman un grafo que revela cómo operan los adversarios de extremo a extremo.

En cuanto a su arquitectura, OpenCTI se basa en una API GraphQL respaldada por Elasticsearch/OpenSearch y una base de datos de grafos, un stream de Redis, un broker de mensajes RabbitMQ, **workers de importación/exportación** y **conectores**. Los conectores recuperan información de fuentes externas (MITRE ATT&CK, MISP, AlienVault OTX, CISA, abuse.ch, etc.), la convierten en paquetes STIX 2.1 y los envían a la plataforma; los workers los ingieren luego en el grafo. El cliente oficial de Python, **pycti** (`OpenCTIApiClient`), es la interfaz programática que los analistas usan para crear entidades, construir relaciones y enviar paquetes STIX.

Esta habilidad sigue la documentación oficial de OpenCTI (`docs.opencti.io`) y el repositorio `OpenCTI-Platform/client-python` (pycti). Se mapea a MITRE ATT&CK **T1589 (Gather Victim Identity Information)** como parte del ciclo de vida de análisis CTI: OpenCTI es donde se consolida, deduplica y modela el reconocimiento y las técnicas adversarias observadas en los informes para que los equipos de detección y respuesta puedan actuar sobre ellas.

## Cuándo utilizarlo

- Al construir una base de conocimiento centralizada y nativa de STIX sobre actores de amenazas, campañas y TTP
- Al correlacionar IOC e informes de múltiples feeds en un único grafo de adversarios
- Al mapear la actividad observada a técnicas de MITRE ATT&CK para análisis de cobertura y brechas
- Al producir inteligencia estructurada (paquetes STIX) para ingeniería de detección posterior
- Al seguir la atribución: qué conjuntos de intrusión se atribuyen a qué actores y campañas
- Al automatizar la ingesta de CTI mediante conectores y la API de pycti

## Requisitos previos

- Docker y Docker Compose (OpenCTI se despliega como una pila de contenedores)
- Python 3.8+ para el cliente pycti:
  ```bash
  pip install pycti stix2
  ```
- Una instancia de OpenCTI y un token de API (Profile > API access en la interfaz web)
- Familiaridad con el modelo de datos STIX 2.1 (SDO, SRO, observables)
- RabbitMQ, Redis y Elasticsearch/OpenSearch accesibles por la plataforma (gestionados por el compose de referencia)

## Objetivos

- Desplegar una plataforma OpenCTI con workers mediante Docker Compose
- Autenticarse en la API GraphQL con pycti usando un token de API
- Crear objetos principales de dominio STIX: Threat Actor, Intrusion Set, Campaign, Attack Pattern y Malware
- Construir relaciones (`uses`, `attributed-to`, `targets`) para formar el grafo de adversarios
- Habilitar conectores (MITRE ATT&CK, MISP) para ingesta automatizada de inteligencia
- Enviar paquetes STIX 2.1 mediante `send_stix2_bundle`
- Consultar el grafo y exportar el perfil completo de TTP de un actor

## Mapeo a MITRE ATT&CK

| ID | Nombre | Relevancia |
|----|------|-----------|
| T1589 | Gather Victim Identity Information | OpenCTI consolida la inteligencia de reconocimiento y selección de víctimas observada en los informes en un grafo de conocimiento estructurado y consultable que apoya el análisis del adversario. |

## Flujo de trabajo

### Paso 1: Desplegar la plataforma OpenCTI

Usa la pila oficial de Docker Compose. Genera los tokens y UUID requeridos e inicia la plataforma, los workers y las dependencias.

```bash
git clone https://github.com/OpenCTI-Platform/docker.git opencti-docker
cd opencti-docker

# Generate required secrets (UUID v4 for tokens, base64 for app secret)
cat > .env <<EOF
OPENCTI_ADMIN_EMAIL=admin@opencti.local
OPENCTI_ADMIN_PASSWORD=$(openssl rand -hex 16)
OPENCTI_ADMIN_TOKEN=$(cat /proc/sys/kernel/random/uuid)
OPENCTI_BASE_URL=http://localhost:8080
MINIO_ROOT_USER=$(cat /proc/sys/kernel/random/uuid)
MINIO_ROOT_PASSWORD=$(cat /proc/sys/kernel/random/uuid)
RABBITMQ_DEFAULT_USER=guest
RABBITMQ_DEFAULT_PASS=guest
ELASTIC_MEMORY_SIZE=4G
CONNECTOR_HISTORY_ID=$(cat /proc/sys/kernel/random/uuid)
CONNECTOR_EXPORT_FILE_STIX_ID=$(cat /proc/sys/kernel/random/uuid)
EOF

# Increase vm.max_map_count for Elasticsearch, then start the stack
sudo sysctl -w vm.max_map_count=1048575
docker compose up -d
```

Accede a la interfaz web en `http://localhost:8080` e inicia sesión con las credenciales de administrador de `.env`.

### Paso 2: Autenticarse con pycti

Crea una instancia de `OpenCTIApiClient` usando la URL de tu plataforma y el token de API.

```python
from pycti import OpenCTIApiClient

opencti = OpenCTIApiClient(
    "http://localhost:8080",
    "YOUR_API_TOKEN",  # from Profile > API access, or OPENCTI_ADMIN_TOKEN
)
```

### Paso 3: Crear objetos principales de dominio STIX

Crea un Threat Actor, un Intrusion Set, una Campaign y un Attack Pattern. Las llamadas `create()` de pycti actúan como upsert cuando `update=True`.

```python
# Threat Actor (group)
actor = opencti.threat_actor_group.create(
    name="APT-EXAMPLE",
    description="Financially motivated intrusion group tracked in this case.",
    threat_actor_types=["crime-syndicate"],
)

# Intrusion Set
intrusion_set = opencti.intrusion_set.create(
    name="EXAMPLE-SET",
    description="Cluster of activity sharing infrastructure and TTPs.",
)

# Campaign
campaign = opencti.campaign.create(
    name="Operation Example 2026",
    description="Spearphishing campaign targeting the finance sector.",
)

# Attack Pattern linked to MITRE ATT&CK (x_mitre_id maps to the technique)
technique = opencti.attack_pattern.create(
    name="Spearphishing Attachment",
    x_mitre_id="T1566.001",
)
```

### Paso 4: Construir relaciones para formar el grafo

Conecta los objetos con relaciones STIX para que el grafo refleje cómo opera el adversario.

```python
# Intrusion set attributed to the threat actor
opencti.stix_core_relationship.create(
    fromId=intrusion_set["id"],
    toId=actor["id"],
    relationship_type="attributed-to",
)

# Campaign attributed to the intrusion set
opencti.stix_core_relationship.create(
    fromId=campaign["id"],
    toId=intrusion_set["id"],
    relationship_type="attributed-to",
)

# Intrusion set uses the technique
opencti.stix_core_relationship.create(
    fromId=intrusion_set["id"],
    toId=technique["id"],
    relationship_type="uses",
)
```

### Paso 5: Agregar indicadores y observables

Crea un indicador con un patrón STIX y vincúlalo al conjunto de intrusión mediante una relación `indicates`.

```python
from dateutil.parser import parse

date = parse("2026-06-01").strftime("%Y-%m-%dT%H:%M:%SZ")

indicator = opencti.indicator.create(
    name="C2 domain for Operation Example",
    pattern_type="stix",
    pattern="[domain-name:value = 'malicious-c2.example']",
    x_opencti_main_observable_type="Domain-Name",
    valid_from=date,
)

opencti.stix_core_relationship.create(
    fromId=indicator["id"],
    toId=intrusion_set["id"],
    relationship_type="indicates",
)
```

### Paso 6: Enviar un paquete STIX 2.1 directamente

Para ingesta masiva, construye un paquete STIX y envíalo con `import_bundle_from_json`.

```python
import json

with open("threat_report_bundle.json") as f:
    bundle = json.load(f)

opencti.stix2.import_bundle_from_json(
    json.dumps(bundle),
    update=True,
)
```

### Paso 7: Habilitar conectores para ingesta automatizada

Agrega conectores a la pila compose para que la inteligencia externa (MITRE ATT&CK, MISP) se ingiera de forma continua. Cada conector requiere su propio token.

```yaml
# Append to docker-compose.yml under services:
  connector-mitre:
    image: opencti/connector-mitre:latest
    environment:
      - OPENCTI_URL=http://opencti:8080
      - OPENCTI_TOKEN=${CONNECTOR_MITRE_TOKEN}
      - CONNECTOR_ID=${CONNECTOR_MITRE_ID}
      - CONNECTOR_TYPE=EXTERNAL_IMPORT
      - CONNECTOR_NAME=MITRE ATT&CK
      - CONNECTOR_SCOPE=tool,report,malware,identity,attack-pattern,intrusion-set,campaign
      - MITRE_INTERVAL=7   # days
    restart: always
```

```bash
docker compose up -d connector-mitre
```

### Paso 8: Consultar el grafo y exportar el perfil de un actor

Recupera el panorama completo del adversario para informes e ingeniería de detección.

```python
# Resolve all techniques an intrusion set uses
iset = opencti.intrusion_set.read(filters={
    "mode": "and",
    "filters": [{"key": "name", "values": ["EXAMPLE-SET"]}],
    "filterGroups": [],
})

rels = opencti.stix_core_relationship.list(
    fromId=iset["id"],
    relationship_type="uses",
)
for r in rels:
    print(r["to"]["name"], r["to"].get("x_mitre_id"))
```

## Herramientas y recursos

| Herramienta | Propósito | Origen |
|------|---------|--------|
| OpenCTI Platform | Grafo de conocimiento STIX 2.1 de inteligencia de amenazas | https://github.com/OpenCTI-Platform/opencti |
| OpenCTI Docker | Pila compose de referencia | https://github.com/OpenCTI-Platform/docker |
| pycti | Cliente oficial Python para la API GraphQL | https://github.com/OpenCTI-Platform/client-python |
| OpenCTI Connectors | Importadores (MITRE, MISP, OTX, CISA, abuse.ch) | https://github.com/OpenCTI-Platform/connectors |
| Documentación de OpenCTI | Documentación oficial | https://docs.opencti.io/latest/ |
| Especificación STIX 2.1 | Modelo de datos subyacente | https://oasis-open.github.io/cti-documentation/ |

## Hoja de referencia de objetos STIX (entidades de pycti)

| Entidad pycti | Tipo STIX | Uso |
|--------------|-----------|-----|
| `threat_actor_group` | threat-actor | Grupo adversario con nombre |
| `intrusion_set` | intrusion-set | Actividad agrupada / conjunto seguido |
| `campaign` | campaign | Operación acotada en el tiempo |
| `attack_pattern` | attack-pattern | Técnica de MITRE ATT&CK |
| `malware` | malware | Herramienta o implante |
| `indicator` | indicator | Patrón de detección (STIX/Sigma/YARA) |
| `vulnerability` | vulnerability | CVE |
| `stix_core_relationship` | relationship | `uses`, `attributed-to`, `targets`, `indicates` |

## Criterios de validación

- [ ] Plataforma OpenCTI y workers desplegados y accesibles en la URL base
- [ ] `pycti` se autentica con un token de API válido
- [ ] Objetos Threat Actor, Intrusion Set, Campaign y Attack Pattern creados
- [ ] Relaciones (`attributed-to`, `uses`, `indicates`) establecidas entre objetos
- [ ] Al menos un indicador creado y vinculado a un conjunto de intrusión
- [ ] Un paquete STIX 2.1 ingerido mediante `import_bundle_from_json`
- [ ] Conector de MITRE ATT&CK habilitado e importando técnicas
- [ ] Perfil de TTP del conjunto de intrusión consultable y exportable
