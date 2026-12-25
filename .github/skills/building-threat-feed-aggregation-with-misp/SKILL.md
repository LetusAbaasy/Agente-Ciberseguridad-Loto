---`r`n---
name: building-threat-feed-aggregation-with-misp
description: Implementar MISP mediante Docker y configurar feeds desde fuentes como abuse.ch, AlienVault OTX y CIRCL para aglomerar, correlacionar y distribuir inteligencia de amenazas, incluyendo sincronización automática de feeds y integración basada en STIX/TAXII con Splunk, Elasticsearch y plataformas SOAR. Utilizar cuando se esté implementando gestión centralizada de IOCs o conectando múltiples fuentes de feeds de amenazas a un SIEM.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- misp
- threat-feed
- aggregation
- indicator
- sharing
- correlation
- siem-integration
- threat-intelligence
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1071
- T1105
- T1588.001
---`r`n# Construcción de la Agregación de Flujos de Amenazas con MISP

## Visión general

MISP es la plataforma de inteligencia de amenazas de código abierto líder para recopilar, almacenar, distribuir y compartir indicadores y inteligencia de ciberseguridad. Agrupa flujos desde fuentes de OSINT, proveedores comerciales y comunidades de intercambio en una plataforma unificada con correlación automática, exportación STIX/TAXII y integración directa con SIEMs y herramientas de seguridad. Esta habilidad cubre la implementación de MISP mediante Docker, configuración de flujos desde fuentes como abuse.ch, AlienVault OTX y CIRCL, establecimiento de sincronización automática de flujos y su integración con Splunk, Elasticsearch y plataformas SOAR.

## Cuándo utilizar

- Cuando se implemente o configure la capacidad de agregación de flujos de amenazas con MISP en tu entorno
- Cuando se establezcan controles de seguridad alineados a requisitos de cumplimiento
- Cuando se construya o mejore la arquitectura de seguridad para este dominio
- Cuando se realicen evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Docker y Docker Compose para despliegue
- Python 3.9+ con la biblioteca `pymisp` para interacción API
- Servidor Linux con 8GB+ de RAM para despliegue en producción
- Conocimiento sobre tipos de IOCs y ciclo de vida de inteligencia de amenazas
- Acceso de red a URLs externas de flujos

## Conceptos clave

### Arquitectura de MISP

MISP almacena la inteligencia de amenazas como Eventos que contienen Atributos (IOCs) organizados por tipo y categoría. Los Eventos pueden tener Etiquetas (MITRE ATT&CK, marcado TLP, etiquetas sectoriales), Galaxias (perfiles de actores maliciosos, familias de malware, patrones de ataque) y Objetos (agrupaciones estructuradas de atributos relacionados). Los Eventos se correlacionan automáticamente en la instancia.

### Tipos de Flujos

MISP admite tres formatos de flujos: formato MISP (eventos JSON nativos), CSV (IOCs separados por comas) y texto libre (texto no estructurado con extracción automática de IOCs). Los flujos pueden ser remotos (descargados desde URLs) o locales (archivos subidos). MISP incluye más de 80 flujos OSINT predeterminados, incluyendo abuse.ch URLhaus, Botvrij, CIRCL OSINT y análisis de tráfico malicioso.

### Compartir y Sincronizar

Las instancias de MISP pueden sincronizarse con otras instancias mediante mecanismos push/pull. Los grupos de compartición controlan la distribución (solo organización, esta comunidad, comunidades conectadas, todas las comunidades). El módulo servidor TAXII permite integración con consumidores STIX/TAXII.

## Flujo de trabajo

### Paso 1: Desplegar MISP mediante Docker

```yaml
# docker-compose.yml for MISP deployment
services:
  misp:
    image: coolacid/misp-docker:core-latest
    container_name: misp
    restart: unless-stopped
    ports:
      - "443:443"
      - "80:80"
    environment:
      - MYSQL_HOST=misp-db
      - MYSQL_DATABASE=misp
      - MYSQL_USER=misp
      - MYSQL_PASSWORD=misp_db_password_change_me
      - MISP_ADMIN_EMAIL=admin@organization.com
      - MISP_ADMIN_PASSPHRASE=admin_password_change_me
      - MISP_BASEURL=https://misp.organization.com
      - POSTFIX_RELAY_HOST=smtp.organization.com
      - TIMEZONE=UTC
    volumes:
      - misp-data:/var/www/MISP/app/files
      - misp-config:/var/www/MISP/app/Config
    depends_on:
      - misp-db
      - misp-redis

  misp-db:
    image: mysql:8.0
    container_name: misp-db
    restart: unless-stopped
    environment:
      - MYSQL_DATABASE=misp
      - MYSQL_USER=misp
      - MYSQL_PASSWORD=misp_db_password_change_me
      - MYSQL_ROOT_PASSWORD=root_password_change_me
    volumes:
      - misp-db-data:/var/lib/mysql

  misp-redis:
    image: redis:7
    container_name: misp-redis
    restart: unless-stopped

volumes:
  misp-data:
  misp-config:
  misp-db-data:
```

### Paso 2: Configurar Flujos mediante API PyMISP

```python
from pymisp import PyMISP, MISPFeed
import json

class MISPFeedManager:
    def __init__(self, misp_url, misp_key, verify_ssl=False):
        self.misp = PyMISP(misp_url, misp_key, verify_ssl)
        print(f"[+] Connected to MISP: {misp_url}")

    def list_feeds(self):
        """List all configured feeds."""
        feeds = self.misp.feeds()
        enabled = [f for f in feeds if f.get("Feed", {}).get("enabled")]
        disabled = [f for f in feeds if not f.get("Feed", {}).get("enabled")]
        print(f"[+] Feeds: {len(enabled)} enabled, {len(disabled)} disabled")
        return feeds

    def enable_default_feeds(self):
        """Enable recommended default OSINT feeds."""
        recommended_feeds = [
            "CIRCL OSINT Feed",
            "Botvrij.eu - Indicators of Compromise",
            "abuse.ch URLhaus Host file",
            "abuse.ch Feodo Tracker",
            "abuse.ch SSL Blacklist",
            "malwaredomainlist",
            "CyberCure - IP Feed",
        ]

        feeds = self.misp.feeds()
        enabled_count = 0
        for feed in feeds:
            feed_data = feed.get("Feed", {})
            if feed_data.get("name") in recommended_feeds:
                if not feed_data.get("enabled"):
                    self.misp.enable_feed(feed_data["id"])
                    self.misp.enable_feed_cache(feed_data["id"])
                    enabled_count += 1
                    print(f"  [+] Enabled: {feed_data['name']}")

        print(f"[+] Enabled {enabled_count} feeds")

    def add_custom_feed(self, name, url, provider, feed_format="csv",
                        input_source="network", enabled=True):
        """Add a custom threat intelligence feed."""
        feed = MISPFeed()
        feed.name = name
        feed.provider = provider
        feed.url = url
        feed.source_format = feed_format
        feed.input_source = input_source
        feed.enabled = enabled
        feed.caching_enabled = True
        feed.publish = False
        feed.distribution = "3"  # All communities

        result = self.misp.add_feed(feed)
        if "Feed" in result:
            feed_id = result["Feed"]["id"]
            print(f"[+] Added feed: {name} (ID: {feed_id})")
            return feed_id
        else:
            print(f"[-] Error adding feed: {result}")
            return None

    def fetch_all_feeds(self):
        """Trigger fetch for all enabled feeds."""
        feeds = self.misp.feeds()
        for feed in feeds:
            feed_data = feed.get("Feed", {})
            if feed_data.get("enabled"):
                self.misp.fetch_feed(feed_data["id"])
                print(f"  [*] Fetching: {feed_data['name']}")
        print("[+] Feed fetch triggered for all enabled feeds")

manager = MISPFeedManager(
    "https://misp.organization.com",
    "YOUR_MISP_API_KEY",
)
manager.enable_default_feeds()
manager.add_custom_feed(
    name="Abuse.ch MalwareBazaar Recent",
    url="https://bazaar.abuse.ch/export/csv/recent/",
    provider="abuse.ch",
    feed_format="csv",
)
manager.fetch_all_feeds()
```

### Paso 3: Buscar y Correlacionar Indicadores

```python
def search_indicators(misp, value=None, type_attribute=None, tags=None, last_days=30):
    """Search MISP for indicators with correlation."""
    from datetime import datetime, timedelta
    date_from = (datetime.now() - timedelta(days=last_days)).strftime("%Y-%m-%d")

    search_params = {
        "date_from": date_from,
        "published": True,
        "enforceWarninglist": True,
    }
    if value:
        search_params["value"] = value
    if type_attribute:
        search_params["type_attribute"] = type_attribute
    if tags:
        search_params["tags"] = tags

    results = misp.search("attributes", **search_params)
    attributes = results.get("Attribute", [])
    print(f"[+] Search returned {len(attributes)} attributes")

    # Group by event for context
    events = {}
    for attr in attributes:
        event_id = attr.get("event_id", "")
        if event_id not in events:
            events[event_id] = {"attributes": [], "tags": set()}
        events[event_id]["attributes"].append({
            "type": attr.get("type", ""),
            "value": attr.get("value", ""),
            "category": attr.get("category", ""),
            "timestamp": attr.get("timestamp", ""),
        })
        for tag in attr.get("Tag", []):
            events[event_id]["tags"].add(tag.get("name", ""))

    return {"attributes": attributes, "events": events}

# Search for specific IOC
misp = manager.misp
results = search_indicators(misp, value="203.0.113.1")
results_by_type = search_indicators(misp, type_attribute="ip-dst", last_days=7)
results_by_tag = search_indicators(misp, tags=["tlp:white", "type:OSINT"])
```

### Paso 4: Exportar a SIEM (Splunk / Elasticsearch)

```python
import requests
from datetime import datetime, timedelta

class MISPSIEMExporter:
    def __init__(self, misp_client):
        self.misp = misp_client

    def export_to_splunk(self, splunk_url, hec_token, days=7):
        """Export recent MISP indicators to Splunk via HEC."""
        date_from = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
        results = self.misp.search("attributes", date_from=date_from,
                                    published=True, enforceWarninglist=True)
        attributes = results.get("Attribute", [])

        headers = {"Authorization": f"Splunk {hec_token}"}
        exported = 0
        for attr in attributes:
            event = {
                "event": {
                    "ioc_type": attr.get("type", ""),
                    "ioc_value": attr.get("value", ""),
                    "category": attr.get("category", ""),
                    "event_id": attr.get("event_id", ""),
                    "timestamp": attr.get("timestamp", ""),
                    "tags": [t.get("name", "") for t in attr.get("Tag", [])],
                },
                "sourcetype": "misp:attribute",
                "source": "misp",
                "index": "threat_intel",
            }
            resp = requests.post(
                f"{splunk_url}/services/collector/event",
                headers=headers, json=event,
                verify=not os.environ.get("SKIP_TLS_VERIFY", "").lower() == "true",  # Set SKIP_TLS_VERIFY=true for self-signed certs in lab environments
            )
            if resp.status_code == 200:
                exported += 1

        print(f"[+] Exported {exported}/{len(attributes)} indicators to Splunk")

    def export_ioc_list(self, output_file, ioc_types=None, days=30):
        """Export flat IOC list for firewall/proxy blocklists."""
        ioc_types = ioc_types or ["ip-dst", "domain", "hostname", "url"]
        date_from = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")

        all_iocs = []
        for ioc_type in ioc_types:
            results = self.misp.search(
                "attributes", type_attribute=ioc_type,
                date_from=date_from, published=True,
                enforceWarninglist=True,
            )
            for attr in results.get("Attribute", []):
                all_iocs.append(attr.get("value", ""))

        unique_iocs = sorted(set(all_iocs))
        with open(output_file, "w") as f:
            for ioc in unique_iocs:
                f.write(f"{ioc}\n")

        print(f"[+] Exported {len(unique_iocs)} unique IOCs to {output_file}")

exporter = MISPSIEMExporter(misp)
exporter.export_ioc_list("blocklist_ips.txt", ioc_types=["ip-dst"], days=7)
```

## Criterios de validación

- MISP desplegado y accesible mediante interfaz web y API
- Flujos OSINT predeterminados habilitados y obteniendo datos
- Flujos personalizados añadidos e ingiriendo indicadores
- Indicadores buscables con correlación entre eventos
- IOCs exportados exitosamente a SIEM (Splunk/Elasticsearch)
- Listas de bloqueo generadas para integración en firewall/proxy

## Referencias

- [Proyecto MISP](https://www.misp-project.org/)
- [Repositorio GitHub de MISP](https://github.com/MISP/MISP)
- [Flujos predeterminados de MISP](https://www.misp-project.org/feeds/)
- [Documentación PyMISP](https://pymisp.readthedocs.io/)
- [Kraven Security: Uso de MISP con Flujos](https://kravensecurity.com/threat-intelligence-with-misp-part-4-using-feeds/)
- [Cosive: ¿Qué es MISP?](https://www.cosive.com/blog/what-is-misp-the-ultimate-introduction)