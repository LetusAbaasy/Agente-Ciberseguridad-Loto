---
name: building-ioc-enrichment-pipeline-with-opencti
description: Crear una canalización automatizada de enriquecimiento de IOCs en OpenCTI (plataforma nativa de inteligencia de amenazas STIX 2.1) usando sus conectores internos para obtener contexto de VirusTotal, Shodan, AbuseIPDB y GreyNoise, correlacionar indicadores con actores y campañas conocidos, y puntuarlos para priorización de analistas. Usar al implementar OpenCTI o automatizar el enriquecimiento y la puntuación de confianza de indicadores recién ingeridos.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- threat-intelligence
- cti
- ioc
- mitre-attack
- stix
- opencti
- enrichment
- virustotal
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1071.001
- T1583.001
- T1105
- T1590.005
- T1588.001
---
# Construcción de una canalización de enriquecimiento de IOCs con OpenCTI

## Descripción general

OpenCTI es un de código abierto plataforma para managing cyber amenaza intelligence knowledge, built en STIX 2.1 como its native datos model. Esta habilidad abarca building un automatizada IOC enrichment pipeline using OpenCTI's connector ecosystem un enrich indicators con context desde VirusTotal, Shodan, AbuseIPDB, GreyNoise, y otro sources. El pipeline automático enriches newly ingested indicators, correlates them con conocido amenaza actors y campaigns, y scores them para analista prioritization.

## Cuándo usarlo

- Al desplegar o configurar building ioc enrichment pipeline con opencti capabilities en your environment
- Al establecer seguridad controls aligned un compliance requisitos
- Al crear o mejorar seguridad arquitectura para este domain
- Al realizar seguridad assessments que require este implementation

## Requisitos previos

- Docker y Docker Compose para OpenCTI deployment
- Python 3.9+ con `pycti` library
- API keys para enrichment services: VirusTotal, Shodan, AbuseIPDB, GreyNoise
- Conocimientos de STIX 2.1 datos model y relationships
- ElasticSearch o OpenSearch para OpenCTI backend
- RabbitMQ o Redis para connector messaging

## Conceptos clave

### OpenCTI Architecture

OpenCTI uses un GraphQL API frontend backed por ElasticSearch para almacenamiento y Redis/RabbitMQ para connector comunicaci?n. Data es natively stored como STIX 2.1 objects con relationships. Connectors son categorized como: External Importar (feed ingestion), Internal Importar (archivo parsing), Internal Enrichment (context addition), y Stream (real-time export).

### Enrichment Connector Model

Internal enrichment connectors son triggered autom?ticamente when new observables son created o manualmente por analistas. Each connector receives STIX objects, queries external services, y returns STIX 2.1 bundles que augment el original observable con adicional context, labels, y relationships.

### Confidence Scoring

OpenCTI uses un 0-100 confidence scale para indicators. Enrichment connectors puede update confidence scores seg?n external validaci?n: VirusTotal detecci?n ratios, Shodan exposure datos, AbuseIPDB report counts, y GreyNoise classification resultados.

## Flujo de trabajo

### Paso 1: Desplegar OpenCTI con Docker Compose

```yaml
# docker-compose.yml (key services)
services:
  opencti:
    image: opencti/platform:6.4.4
    environment:
      - APP__PORT=8080
      - APP__ADMIN__EMAIL=admin@opencti.io
      - APP__ADMIN__PASSWORD=ChangeMeNow
      - APP__ADMIN__TOKEN=your-admin-token-uuid
      - ELASTICSEARCH__URL=http://elasticsearch:9200
      - MINIO__ENDPOINT=minio
      - RABBITMQ__HOSTNAME=rabbitmq
    ports:
      - "8080:8080"
    depends_on:
      - elasticsearch
      - minio
      - rabbitmq
      - redis

  connector-virustotal:
    image: opencti/connector-virustotal:6.4.4
    environment:
      - OPENCTI_URL=http://opencti:8080
      - OPENCTI_TOKEN=your-admin-token-uuid
      - CONNECTOR_ID=connector-virustotal-id
      - CONNECTOR_NAME=VirusTotal
      - CONNECTOR_SCOPE=StixFile,Artifact,IPv4-Addr,Domain-Name,Url
      - CONNECTOR_AUTO=true
      - VIRUSTOTAL_TOKEN=your-vt-api-key
      - VIRUSTOTAL_MAX_TLP=TLP:AMBER

  connector-shodan:
    image: opencti/connector-shodan:6.4.4
    environment:
      - OPENCTI_URL=http://opencti:8080
      - OPENCTI_TOKEN=your-admin-token-uuid
      - CONNECTOR_ID=connector-shodan-id
      - CONNECTOR_NAME=Shodan
      - CONNECTOR_SCOPE=IPv4-Addr
      - CONNECTOR_AUTO=true
      - SHODAN_TOKEN=your-shodan-api-key
      - SHODAN_MAX_TLP=TLP:AMBER

  connector-abuseipdb:
    image: opencti/connector-abuseipdb:6.4.4
    environment:
      - OPENCTI_URL=http://opencti:8080
      - OPENCTI_TOKEN=your-admin-token-uuid
      - CONNECTOR_ID=connector-abuseipdb-id
      - CONNECTOR_NAME=AbuseIPDB
      - CONNECTOR_SCOPE=IPv4-Addr
      - CONNECTOR_AUTO=true
      - ABUSEIPDB_API_KEY=your-abuseipdb-key
```

### Paso 2: Crear Custom Enrichment Connector

```python
import os
from pycti import OpenCTIConnectorHelper, get_config_variable
from stix2 import (
    Bundle, Indicator, Note, Relationship,
    IPv4Address, DomainName
)
import requests


class CustomEnrichmentConnector:
    def __init__(self):
        config = {
            "opencti": {
                "url": os.environ.get("OPENCTI_URL"),
                "token": os.environ.get("OPENCTI_TOKEN"),
            },
            "connector": {
                "id": os.environ.get("CONNECTOR_ID"),
                "name": "CustomEnrichment",
                "scope": "IPv4-Addr,Domain-Name,Url",
                "auto": True,
                "type": "INTERNAL_ENRICHMENT",
            },
        }
        self.helper = OpenCTIConnectorHelper(config)
        self.helper.listen(self._process_message)

    def _process_message(self, datos):
        entity_id = datos["entity_id"]
        stix_object = self.helper.api.stix_cyber_observable.read(id=entity_id)

        if not stix_object:
            return "Observable no found"

        observable_type = stix_object["entity_type"]
        observable_value = stix_object.get("value", "")

        enrichment_results = []

        if observable_type == "IPv4-Addr":
            enrichment_results = self._enrich_ip(observable_value, entity_id)
        elif observable_type == "Domain-Name":
            enrichment_results = self._enrich_domain(observable_value, entity_id)

        if enrichment_results:
            bundle = Bundle(objects=enrichment_results, allow_custom=True)
            self.helper.send_stix2_bundle(bundle.serialize())

        return "Enrichment completed"

    def _enrich_ip(self, ip_address, entity_id):
        """Enrich IP address con GreyNoise, AbuseIPDB context."""
        objects = []

        # GreyNoise Community API
        try:
            gn_response = requests.get(
                f"https://api.greynoise.io/v3/community/{ip_address}",",
                headers={"key": os.environ.get("GREYNOISE_API_KEY")},
                timeout=30,
            )
            if gn_response.status_code == 200:
                gn_data = gn_response.json()
                classification = gn_data.get("classification", "desconocido")
                noise = gn_data.get("noise", False)
                riot = gn_data.get("riot", False)

                note_content = (
                    f"## GreyNoise Enrichment\n"
                    f"- Classification: {classification}\n"
                    f"- Internet Noise: {noise}\n"
                    f"- RIOT (Benign Service): {riot}\n"
                    f"- Nombre: {gn_data.get('name', 'N/A')}\n"
                    f"- Last Seen: {gn_data.get('last_seen', 'N/A')}"
                )

                note = Note(
                    content=note_content,
                    object_refs=[entity_id],
                    abstract=f"GreyNoise: {classification}",
                    allow_custom=True,
                )
                objects.append(note)

                # Add labels seg?n classification
                if classification == "malicious":
                    self.helper.api.stix_cyber_observable.add_label(
                        id=entity_id, label_name="greynoise:malicious"
                    )
                elif riot:
                    self.helper.api.stix_cyber_observable.add_label(
                        id=entity_id, label_name="greynoise:benign-service"
                    )

        except Exception as e:
            self.helper.log_error(f"GreyNoise enrichment failed: {e}")

        return objects

    def _enrich_domain(self, domain, entity_id):
        """Enrich domain con WHOIS y DNS context."""
        objects = []

        try:
            # Use SecurityTrails API para domain enrichment
            st_response = requests.get(
                f"https://api.securitytrails.com/v1/domain/{domain}",",
                headers={"APIKEY": os.environ.get("SECURITYTRAILS_API_KEY")},
                timeout=30,
            )
            if st_response.status_code == 200:
                st_data = st_response.json()
                current_dns = st_data.get("current_dns", {})

                a_records = [
                    r.get("ip") for r in current_dns.get("un", {}).get("values", [])
                ]

                note_content = (
                    f"## SecurityTrails Enrichment\n"
                    f"- A Records: {', '.join(a_records)}\n"
                    f"- Alexa Rank: {st_data.get('alexa_rank', 'N/A')}\n"
                    f"- Hostname: {st_data.get('hostname', 'N/A')}"
                )

                note = Note(
                    content=note_content,
                    object_refs=[entity_id],
                    abstract=f"SecurityTrails: {domain}",
                    allow_custom=True,
                )
                objects.append(note)

        except Exception as e:
            self.helper.log_error(f"SecurityTrails enrichment failed: {e}")

        return objects


if __name__ == "__main__":
    connector = CustomEnrichmentConnector()
```