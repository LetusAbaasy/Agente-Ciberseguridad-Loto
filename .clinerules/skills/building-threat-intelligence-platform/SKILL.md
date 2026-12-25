---`r`n---
name: building-threat-intelligence-platform
description: Diseñar y desplegar una Plataforma de Inteligencia de Amenazas (TIP) integrando herramientas de CTI de código abierto (MISP, OpenCTI, TheHive, Cortex) en un sistema unificado con pipelines de ingesta de feeds, flujos de enriquecimiento, interoperabilidad STIX/TAXII y dashboards para analistas. Utilizar cuando se esté arquitecturando o implementando una plataforma centralizada de CTI para recopilar, analizar y difundir inteligencia de amenazas a través del equipo de seguridad.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- threat-intelligence
- cti
- ioc
- mitre-attack
- stix
- platform-building
- misp
- opencti
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1071
- T1588.001
- T1591
---`r`n# Construcción de Plataforma de Inteligencia de Amenazas

## Visión general

Construir una Plataforma de Inteligencia de Amenazas (TIP) implica desplegar e integrar múltiples herramientas de CTI en un sistema unificado para la recopilación, análisis, enriquecimiento y difusión de inteligencia de amenazas. Esta habilidad cubre el diseño de la arquitectura de TIP utilizando herramientas de código abierto (MISP, OpenCTI, TheHive, Cortex), configurar pipelines de ingesta de feeds, establecer flujos de enriquecimiento, implementar interoperabilidad STIX/TAXII y construir dashboards para analistas de CTI.

## Cuándo utilizar

- Cuando se despliega o configura la capacidad de plataforma de inteligencia de amenazas en tu entorno
- Cuando se establecen controles de seguridad alineados con requisitos de cumplimiento
- Cuando se construye o mejora la arquitectura de seguridad para este dominio
- Cuando se realizan evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Docker y Docker Compose para desplegar componentes de la plataforma
- Python 3.9+ con las bibliotecas `pymisp`, `pycti`, `thehive4py`
- Cluster de Elasticsearch/OpenSearch para almacenamiento de datos
- Redis y RabbitMQ para cola de mensajes
- Conocimiento del modelo de datos STIX 2.1 y transporte TAXII 2.1
- Claves API para servicios de enriquecimiento (VirusTotal, Shodan, AbuseIPDB)

## Conceptos clave

### Componentes de la arquitectura TIP
1. **Capa de Recolección**: Ingestión de feeds desde fuentes OSINT, comerciales e internas
2. **Capa de Almacenamiento**: Elasticsearch/OpenSearch para datos indexados de CTI con esquema STIX 2.1
3. **Capa de Análisis**: OpenCTI para análisis de grafo de conocimiento y MISP para correlación de IOC
4. **Capa de Enriquecimiento**: Analizadores Cortex para enriquecimiento automático de IOC
5. **Capa de Respuesta**: TheHive para gestión de casos e integración con respuesta a incidentes
6. **Capa de Compartición**: Servidor TAXII para compartir inteligencia externamente

### Puntos de Integración de la Plataforma
- **MISP <-> OpenCTI**: Sincronización bidireccional mediante el conector MISP de OpenCTI
- **OpenCTI <-> TheHive**: Creación de alertas/casos desde indicadores de alta confianza
- **TheHive <-> Cortex**: Análisis y enriquecimiento automatizado de observables de casos
- **Todos <-> SIEM**: Push real-time de IOC a Splunk/Elastic mediante API o Kafka

## Flujo de trabajo

### Paso 1: Desplegar la Plataforma con Docker Compose

```yaml
services:
  # --- Storage Layer ---
  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:8.12.0
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
      - "ES_JAVA_OPTS=-Xms2g -Xmx2g"
    ports:
      - "9200:9200"
    volumes:
      - es-data:/usr/share/elasticsearch/data

  redis:
    image: redis:7
    ports:
      - "6379:6379"

  rabbitmq:
    image: rabbitmq:3-management
    ports:
      - "5672:5672"
      - "15672:15672"

  minio:
    image: minio/minio
    command: server /data --console-address ":9001"
    ports:
      - "9000:9000"
      - "9001:9001"

  # --- MISP ---
  misp:
    image: ghcr.io/misp/misp-docker/misp-core:latest
    ports:
      - "8443:443"
    environment:
      - MISP_ADMIN_EMAIL=admin@tip.local
      - MISP_BASEURL=https://localhost:8443
    volumes:
      - misp-data:/var/www/MISP/app/files

  # --- OpenCTI ---
  opencti:
    image: opencti/platform:6.4.4
    environment:
      - APP__PORT=8080
      - APP__ADMIN__EMAIL=admin@tip.local
      - APP__ADMIN__PASSWORD=TIPAdminPassword
      - APP__ADMIN__TOKEN=tip-opencti-token-uuid
      - ELASTICSEARCH__URL=http://elasticsearch:9200
      - MINIO__ENDPOINT=minio
      - RABBITMQ__HOSTNAME=rabbitmq
      - REDIS__HOSTNAME=redis
    ports:
      - "8080:8080"
    depends_on:
      - elasticsearch
      - redis
      - rabbitmq
      - minio

  # --- TheHive ---
  thehive:
    image: strangebee/thehive:5.3
    environment:
      - TH_CORTEX_URL=http://cortex:9001
    ports:
      - "9000:9000"
    depends_on:
      - elasticsearch

  # --- Cortex ---
  cortex:
    image: thehiveproject/cortex:3.1.8
    ports:
      - "9001:9001"
    depends_on:
      - elasticsearch

volumes:
  es-data:
  misp-data:
```

### Paso 2: Configurar el Pipeline de Ingesta de Feeds

```python
from pymisp import PyMISP
from pycti import OpenCTIApiClient
import json

class TIPFeedManager:
    """Manage threat intelligence feed ingestion across platform components."""

    def __init__(self, misp_url, misp_key, opencti_url, opencti_token):
        self.misp = PyMISP(misp_url, misp_key, ssl=False)
        self.opencti = OpenCTIApiClient(opencti_url, opencti_token)

    def configure_osint_feeds(self):
        """Enable default OSINT feeds in MISP."""
        osint_feeds = [
            {"name": "CIRCL OSINT", "id": 1},
            {"name": "Botvrij.eu", "id": 2},
            {"name": "abuse.ch URLhaus", "id": 5},
            {"name": "abuse.ch Feodo Tracker", "id": 6},
        ]
        for feed in osint_feeds:
            try:
                self.misp.enable_feed(feed["id"])
                self.misp.fetch_feed(feed["id"])
                print(f"[+] Enabled feed: {feed['name']}")
            except Exception as e:
                print(f"[-] Failed: {feed['name']}: {e}")

    def configure_opencti_connectors(self):
        """List and verify OpenCTI connector status."""
        connectors = self.opencti.connector.list()
        for conn in connectors:
            print(
                f"  Connector: {conn['name']} - "
                f"Active: {conn['active']} - "
                f"Type: {conn['connector_type']}"
            )

    def sync_misp_to_opencti(self):
        """Verify MISP-OpenCTI sync is operational."""
        # OpenCTI MISP connector handles this automatically
        # Check connector status
        connectors = self.opencti.connector.list()
        misp_connector = [
            c for c in connectors if "misp" in c["name"].lower()
        ]
        if misp_connector:
            print(f"[+] MISP connector active: {misp_connector[0]['active']}")
        else:
            print("[-] MISP connector not found - configure in Docker Compose")
```

### Paso 3: Construir el Pipeline de Enriquecimiento con Cortex

```python
import requests

class CortexEnrichment:
    """Integrate Cortex analyzers for automated enrichment."""

    def __init__(self, cortex_url, cortex_key):
        self.url = cortex_url
        self.headers = {"Authorization": f"Bearer {cortex_key}"}

    def list_analyzers(self):
        """List available Cortex analyzers."""
        resp = requests.get(
            f"{self.url}/api/analyzer",
            headers=self.headers,
            timeout=30,
        )
        if resp.status_code == 200:
            analyzers = resp.json()
            for a in analyzers:
                print(f"  {a['name']}: {a.get('description', '')[:60]}")
            return analyzers
        return []

    def analyze_observable(self, observable_type, observable_value, analyzer_id):
        """Submit an observable for analysis."""
        job = {
            "data": observable_value,
            "dataType": observable_type,
            "tlp": 2,
            "message": "TIP automated enrichment",
        }
        resp = requests.post(
            f"{self.url}/api/analyzer/{analyzer_id}/run",
            json=job,
            headers=self.headers,
            timeout=30,
        )
        if resp.status_code == 200:
            return resp.json()
        return None

    def get_job_report(self, job_id):
        """Get the report for a completed analysis job."""
        resp = requests.get(
            f"{self.url}/api/job/{job_id}/report",
            headers=self.headers,
            timeout=60,
        )
        if resp.status_code == 200:
            return resp.json()
        return None
```

### Paso 4: Implementar Métricas del Dashboard para Analistas

```python
class TIPMetrics:
    """Collect platform metrics for analyst dashboards."""

    def __init__(self, misp, opencti):
        self.misp = misp
        self.opencti = opencti

    def get_platform_stats(self):
        """Collect statistics across all platform components."""
        stats = {}

        # MISP stats
        misp_stats = self.misp.get_server_statistics()
        stats["misp"] = {
            "total_events": misp_stats.get("event_count", 0),
            "total_attributes": misp_stats.get("attribute_count", 0),
            "active_feeds": len([
                f for f in self.misp.feeds()
                if f.get("Feed", {}).get("enabled")
            ]),
        }

        # OpenCTI stats via GraphQL
        stats["opencti"] = {
            "total_indicators": self.opencti.indicator.list(
                first=0, withPagination=True
            ).get("pagination", {}).get("globalCount", 0),
            "total_reports": self.opencti.report.list(
                first=0, withPagination=True
            ).get("pagination", {}).get("globalCount", 0),
        }

        return stats
```

## Criterios de validación

- Todos los componentes de la plataforma (MISP, OpenCTI, TheHive, Cortex) desplegados y accesibles
- Sincronización bidireccional MISP-OpenCTI operativa
- Al menos 3 feeds OSINT ingiriendo datos
- Analizadores Cortex configurados y retornando resultados de enriquecimiento
- Dashboard de métricas de la plataforma mostrando estadísticas en tiempo real
- Exportación STIX/TAXII funcional para compartir inteligencia

## Referencias

- [Documentación de OpenCTI](https://docs.opencti.io/)
- [Proyecto MISP](https://www.misp-project.org/)
- [Proyecto TheHive](https://thehive-project.org/)
- [Documentación de Cortex](https://github.com/TheHive-Project/Cortex)
- [Integración MISP-OpenCTI](https://docs.opencti.io/latest/deployment/connectors/)